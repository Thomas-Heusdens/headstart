# Tests for New-HeadStartAction: the factory for HeadStart.Action objects.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'New-HeadStartAction' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds findings from short descriptions and runs New-HeadStartAction.
        .DESCRIPTION
            Each description is a hashtable with the values that differ from a ranked, fixed
            glibc finding on host01 (Debian:12, CVE-2023-4911, fixed in 2.36-9+deb12u3, on KEV,
            score 79). A value of $null leaves that field out. Findings with the same Address
            share one HeadStart.Host object, as they do in a real run.
        .PARAMETER Findings
            One hashtable per finding to build.
        .PARAMETER Parameters
            The parameters for New-HeadStartAction, except Findings, as a hashtable for splatting.
        .EXAMPLE
            Invoke-NewAction -Findings @{ Score = 40.0 } -Parameters @{ TargetVersion = '2.36-9+deb12u3' }
            Returns an Update action for one glibc finding with score 40.
        #>
        function script:Invoke-NewAction {
            param(
                [hashtable[]]$Findings,
                [hashtable]$Parameters = @{}
            )

            InModuleScope HeadStart -Parameters @{ Specs = $Findings; Splat = $Parameters } {
                param($Specs, $Splat)

                $defaults = @{
                    Address      = 'host01.example.test'
                    Ecosystem    = 'Debian:12'
                    Name         = 'libc6'
                    SourceName   = 'glibc'
                    Status       = 'Vulnerable'
                    Cve          = 'CVE-2023-4911'
                    OsvIds       = @('DSA-5514-1')
                    FixedVersion = '2.36-9+deb12u3'
                    OnKev        = 'Yes'
                    Score        = 79.0
                }
                $hostsByAddress = @{}

                $findingObjects = foreach ($spec in $Specs) {
                    $values = $defaults.Clone()
                    foreach ($key in $spec.Keys) {
                        $values[$key] = $spec[$key]
                    }

                    if (-not $hostsByAddress.ContainsKey($values.Address)) {
                        $hostParameters = @{ Address = $values.Address; Port = 22; User = 'scanuser'; Status = 'Ready' }
                        if ($null -ne $values.Ecosystem) {
                            $hostParameters.Ecosystem = $values.Ecosystem
                        }
                        $hostsByAddress[$values.Address] = New-HeadStartHost @hostParameters
                    }
                    $package = New-HeadStartPackage -TargetHost $hostsByAddress[$values.Address] -Name $values.Name `
                        -Version '2.36-9' -SourceName $values.SourceName -SourceVersion '2.36-9'

                    if ($values.Status -eq 'NotAssessed') {
                        New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                        continue
                    }
                    $findingParameters = @{ Package = $package; Status = 'Vulnerable'; OsvIds = $values.OsvIds }
                    foreach ($name in @('Cve', 'FixedVersion', 'OnKev')) {
                        if ($null -ne $values[$name]) {
                            $findingParameters[$name] = $values[$name]
                        }
                    }
                    if ($null -ne $values.Score) {
                        $findingParameters.Score = $values.Score
                        $findingParameters.Explanation = 'Test score.'
                    }
                    New-HeadStartFinding @findingParameters
                }

                New-HeadStartAction -Findings $findingObjects @Splat
            }
        }

        $script:update = @{ TargetVersion = '2.36-9+deb12u3' }
    }

    Context 'with valid input' {
        It 'returns an object with PSTypeName HeadStart.Action' {
            $result = Invoke-NewAction -Findings @{} -Parameters $script:update

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.Action'
        }

        It 'has exactly the fields of the HeadStart.Action contract, in order' {
            $result = Invoke-NewAction -Findings @{} -Parameters $script:update

            $result.PSObject.Properties.Name -join ',' |
                Should -Be 'Score,Type,Ecosystem,SourceName,TargetVersion,PackageNames,Hosts,Cves,KevCves,OtherIds,Findings'
        }

        It 'creates an Update action from one finding, with every field derived from it' {
            $result = Invoke-NewAction -Findings @{} -Parameters $script:update

            $result.Score | Should -Be 79.0
            $result.Type | Should -Be 'Update'
            $result.Ecosystem | Should -Be 'Debian:12'
            $result.SourceName | Should -Be 'glibc'
            $result.TargetVersion | Should -Be '2.36-9+deb12u3'
            $result.PackageNames | Should -Be @('libc6')
            $result.Hosts.Count | Should -Be 1
            $result.Hosts[0].PSObject.TypeNames | Should -Contain 'HeadStart.Host'
            $result.Hosts[0].Address | Should -Be 'host01.example.test'
            $result.Cves | Should -Be @('CVE-2023-4911')
            $result.KevCves | Should -Be @('CVE-2023-4911')
            $result.Findings.Count | Should -Be 1
            $result.Findings[0].PSObject.TypeNames | Should -Contain 'HeadStart.Finding'
        }

        It 'takes the highest score of its findings' {
            $findings = @(@{ Score = 40.0 }, @{ Score = 79.0 }, @{ Score = 55.5 })

            (Invoke-NewAction -Findings $findings -Parameters $script:update).Score | Should -Be 79.0
        }

        It 'lists each host once, even when it has several findings' {
            $findings = @(
                @{ Address = 'host01.example.test'; Cve = 'CVE-2023-4911' }
                @{ Address = 'host01.example.test'; Cve = 'CVE-2023-4806' }
                @{ Address = 'host02.example.test'; Cve = 'CVE-2023-4911' }
            )

            $result = Invoke-NewAction -Findings $findings -Parameters $script:update

            $result.Hosts.Count | Should -Be 2
            $result.Hosts.Address | Should -Be @('host01.example.test', 'host02.example.test')
            $result.Findings.Count | Should -Be 3
        }

        It 'lists each CVE once, sorted' {
            $findings = @(
                @{ Address = 'host01.example.test'; Cve = 'CVE-2023-4911' }
                @{ Address = 'host02.example.test'; Cve = 'CVE-2023-4911' }
                @{ Address = 'host02.example.test'; Cve = 'CVE-2023-4806' }
            )

            (Invoke-NewAction -Findings $findings -Parameters $script:update).Cves |
                Should -Be @('CVE-2023-4806', 'CVE-2023-4911')
        }

        It 'lists each binary package from the source package once' {
            $findings = @(
                @{ Name = 'libc6'; Cve = 'CVE-2023-4911' }
                @{ Name = 'libc-bin'; Cve = 'CVE-2023-4911' }
                @{ Name = 'libc6'; Cve = 'CVE-2023-4806' }
            )

            $result = Invoke-NewAction -Findings $findings -Parameters $script:update

            $result.PackageNames.Count | Should -Be 2
            $result.PackageNames | Should -Contain 'libc6'
            $result.PackageNames | Should -Contain 'libc-bin'
        }

        It 'lists only the CVEs that are on KEV in KevCves' {
            $findings = @(
                @{ Cve = 'CVE-2023-4911'; OnKev = 'Yes' }
                @{ Cve = 'CVE-2023-4806'; OnKev = 'No' }
            )

            (Invoke-NewAction -Findings $findings -Parameters $script:update).KevCves | Should -Be @('CVE-2023-4911')
        }

        It 'has an empty KevCves list, not $null, when KEV was checked and no CVE is on it' {
            $result = Invoke-NewAction -Findings @{ OnKev = 'No' } -Parameters $script:update

            $result.KevCves.GetType().Name | Should -Be 'String[]'
            $result.KevCves.Count | Should -Be 0
        }

        It 'has KevCves $null when a finding has OnKev Unknown, so it never reads as "none exploited"' {
            $findings = @(
                @{ Cve = 'CVE-2023-4911'; OnKev = 'Yes' }
                @{ Cve = 'CVE-2023-4806'; OnKev = 'Unknown' }
            )

            (Invoke-NewAction -Findings $findings -Parameters $script:update).KevCves | Should -BeExactly $null
        }

        It 'accepts any fixed version of its findings as target version' {
            $findings = @(
                @{ Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3' }
                @{ Cve = 'CVE-2023-4806'; FixedVersion = '2.36-9+deb12u2' }
            )

            (Invoke-NewAction -Findings $findings -Parameters $script:update).TargetVersion | Should -Be '2.36-9+deb12u3'
        }

        It 'creates a NoPatch action without target version when no finding has a fix' {
            $result = Invoke-NewAction -Findings @(@{ FixedVersion = $null })

            $result.Type | Should -Be 'NoPatch'
            $result.TargetVersion | Should -BeExactly $null
            $result.Cves | Should -Be @('CVE-2023-4911')
        }

        It 'sorts package names the same way whatever the language of the computer' {
            # In Danish, 'aa' sorts after 'z'; in ordinal order it comes first.
            $findings = @(@{ Name = 'libz1' }, @{ Name = 'libaa1' })
            $culture = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = 'da-DK'
                $result = Invoke-NewAction -Findings $findings -Parameters $script:update
            } finally {
                [cultureinfo]::CurrentCulture = $culture
            }

            $result.PackageNames | Should -Be @('libaa1', 'libz1')
        }
    }

    Context 'with findings without a CVE' {
        It 'lists the OSV IDs of those findings in OtherIds, and only the real CVEs in Cves' {
            $findings = @(
                @{ Cve = 'CVE-2023-4911'; OsvIds = @('DSA-5514-1') }
                @{ Cve = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1') }
            )

            $result = Invoke-NewAction -Findings $findings -Parameters $script:update

            $result.Cves.Count | Should -Be 1
            $result.Cves | Should -Be @('CVE-2023-4911')
            $result.OtherIds.Count | Should -Be 1
            $result.OtherIds | Should -Be @('DLA-4213-1')
        }

        It 'has an empty OtherIds list, not $null, when every finding has a CVE' {
            $result = Invoke-NewAction -Findings @{} -Parameters $script:update

            $result.OtherIds.GetType().Name | Should -Be 'String[]'
            $result.OtherIds.Count | Should -Be 0
        }

        It 'lists each OSV ID once, sorted, with letter case kept apart' {
            $findings = @(
                @{ Address = 'host01.example.test'; Cve = $null; OnKev = 'Unknown'; OsvIds = @('USN-6663-1') }
                @{ Address = 'host02.example.test'; Cve = $null; OnKev = 'Unknown'; OsvIds = @('USN-6663-1') }
                @{ Address = 'host02.example.test'; Cve = $null; OnKev = 'Unknown'; OsvIds = @('usn-6663-1') }
                @{ Address = 'host02.example.test'; Cve = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1') }
            )

            $result = Invoke-NewAction -Findings $findings -Parameters $script:update

            $result.OtherIds -join ',' | Should -BeExactly 'DLA-4213-1,USN-6663-1,usn-6663-1'
        }

        It 'still lists the exploited CVEs in KevCves when another finding has no CVE' {
            $findings = @(
                @{ Cve = 'CVE-2023-4911'; OnKev = 'Yes' }
                @{ Cve = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1') }
            )

            (Invoke-NewAction -Findings $findings -Parameters $script:update).KevCves | Should -Be @('CVE-2023-4911')
        }

        It 'has KevCves $null when no finding has a CVE, so it never reads as "none exploited"' {
            $findings = @(@{ Cve = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1'); FixedVersion = $null })

            $result = Invoke-NewAction -Findings $findings

            $result.Type | Should -Be 'NoPatch'
            $result.KevCves | Should -BeExactly $null
            $result.Cves.GetType().Name | Should -Be 'String[]'
            $result.Cves.Count | Should -Be 0
        }

        It 'names the OSV ID in an error about a finding without a CVE' {
            $findings = @(@{}, @{ Cve = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1'); FixedVersion = $null })

            { Invoke-NewAction -Findings $findings -Parameters $script:update } |
                Should -Throw -ExpectedMessage '*finding DLA-4213-1 in*has no fixed version*'
        }
    }

    Context 'with invalid input' {
        It 'rejects an object that is not a HeadStart.Finding' {
            {
                InModuleScope HeadStart {
                    $notAFinding = [PSCustomObject]@{ Cve = 'CVE-2023-4911' }
                    New-HeadStartAction -Findings $notAFinding -TargetVersion '2.36-9+deb12u3'
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'rejects an empty list of findings' {
            {
                InModuleScope HeadStart {
                    New-HeadStartAction -Findings @() -TargetVersion '2.36-9+deb12u3'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an empty target version' {
            { Invoke-NewAction -Findings @{} -Parameters @{ TargetVersion = '' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'throws when a finding is NotAssessed' {
            $findings = @(@{}, @{ Status = 'NotAssessed' })

            { Invoke-NewAction -Findings $findings -Parameters $script:update } |
                Should -Throw -ExpectedMessage '*must be Vulnerable*'
        }

        It 'throws when a finding has no score' {
            $findings = @(@{}, @{ Cve = 'CVE-2023-4806'; Score = $null })

            { Invoke-NewAction -Findings $findings -Parameters $script:update } |
                Should -Throw -ExpectedMessage '*CVE-2023-4806*needs a score*'
        }

        It 'throws when the host of a finding has no ecosystem' {
            { Invoke-NewAction -Findings @{ Ecosystem = $null } -Parameters $script:update } |
                Should -Throw -ExpectedMessage '*no ecosystem*'
        }

        It 'throws when the findings have a different <Field>' -ForEach @(
            @{ Field = 'SourceName'; Value = 'openssl' }
            @{ Field = 'Ecosystem'; Value = 'Ubuntu:22.04:LTS' }
        ) {
            $other = @{ Address = 'host02.example.test'; Cve = 'CVE-2023-4806' }
            $other[$Field] = $Value

            { Invoke-NewAction -Findings @(@{}, $other) -Parameters $script:update } |
                Should -Throw -ExpectedMessage '*same ecosystem and source package*'
        }

        It 'throws when the target version is not a fixed version of any finding' {
            { Invoke-NewAction -Findings @{} -Parameters @{ TargetVersion = '2.36-9+deb12u9' } } |
                Should -Throw -ExpectedMessage '*not a fixed version*'
        }

        It 'throws when an Update action includes a finding without a fixed version' {
            $findings = @(@{}, @{ Cve = 'CVE-2023-4806'; FixedVersion = $null })

            { Invoke-NewAction -Findings $findings -Parameters $script:update } |
                Should -Throw -ExpectedMessage '*CVE-2023-4806*has no fixed version*'
        }

        It 'throws when a NoPatch action includes a finding with a fixed version' {
            $findings = @(@{ FixedVersion = $null }, @{ Cve = 'CVE-2023-4806' })

            { Invoke-NewAction -Findings $findings } | Should -Throw -ExpectedMessage '*CVE-2023-4806*needs a target version*'
        }
    }
}
