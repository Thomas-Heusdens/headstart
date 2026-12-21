# Tests for Get-HeadStartActionList: the findings of all hosts grouped into one ranked list of actions.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartActionList' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds findings from short descriptions.
        .DESCRIPTION
            Each description is a hashtable with the values that differ from a scored glibc
            finding on host01 (Debian:12, CVE-2023-4911, fixed in 2.36-9+deb12u3, score 50). A
            value of $null leaves that field out. Findings with the same Address share one
            HeadStart.Host object, as they do in a real run.
        .PARAMETER Spec
            One hashtable per finding to build.
        .EXAMPLE
            Get-FindingList -Spec @{ SourceName = 'openssl'; Score = 79 }
            Returns one openssl finding with score 79.
        #>
        function script:Get-FindingList {
            param([hashtable[]]$Spec)

            InModuleScope HeadStart -Parameters @{ Specs = $Spec } {
                param($Specs)

                $hostsByAddress = @{}
                foreach ($spec in $Specs) {
                    $values = @{
                        Address      = 'host01.example.test'
                        Ecosystem    = 'Debian:12'
                        SourceName   = 'glibc'
                        Status       = 'Vulnerable'
                        Cve          = 'CVE-2023-4911'
                        OsvIds       = @('DSA-5514-1')
                        FixedVersion = '2.36-9+deb12u3'
                        OnKev        = 'No'
                        Score        = 50.0
                    }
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
                    $package = New-HeadStartPackage -TargetHost $hostsByAddress[$values.Address] -Name $values.SourceName `
                        -Version '1.0-1' -SourceName $values.SourceName -SourceVersion '1.0-1'

                    if ($values.Status -eq 'NotAssessed') {
                        New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                        continue
                    }
                    $parameters = @{ Package = $package; Status = 'Vulnerable'; OsvIds = $values.OsvIds }
                    foreach ($name in @('Cve', 'FixedVersion', 'OnKev', 'Score')) {
                        if ($null -ne $values[$name]) {
                            $parameters[$name] = $values[$name]
                        }
                    }
                    if ($null -ne $values.Score) {
                        $parameters.Explanation = 'Test score.'
                    }
                    New-HeadStartFinding @parameters
                }
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartActionList inside the module.
        .DESCRIPTION
            Returns the actions one by one, in the order of the list.
        .PARAMETER Finding
            The findings to group.
        .EXAMPLE
            Invoke-ActionList -Finding (Get-FindingList -Spec @{})
            Returns one Update action for glibc.
        #>
        function script:Invoke-ActionList {
            param([object[]]$Finding = @())

            InModuleScope HeadStart -Parameters @{ Finding = $Finding } {
                param($Finding)
                foreach ($action in (Get-HeadStartActionList -Finding $Finding)) {
                    $action
                }
            }
        }
    }

    Context 'grouping' {
        It 'gives one action for one source package on several hosts, with every CVE it closes' {
            $findings = Get-FindingList -Spec @(
                @{ Address = 'host01.example.test'; Cve = 'CVE-2023-4911'; Score = 79 }
                @{ Address = 'host02.example.test'; Cve = 'CVE-2023-4911'; Score = 79 }
                @{ Address = 'host02.example.test'; Cve = 'CVE-2023-4806'; Score = 40 }
            )

            $result = @(Invoke-ActionList -Finding $findings)

            $result.Count | Should -Be 1
            $result[0].Type | Should -Be 'Update'
            $result[0].SourceName | Should -Be 'glibc'
            $result[0].Score | Should -Be 79
            $result[0].Hosts.Count | Should -Be 2
            $result[0].Cves | Should -Be @('CVE-2023-4806', 'CVE-2023-4911')
            $result[0].Findings.Count | Should -Be 3
        }

        It 'takes the highest fixed version by the Debian rules, not as text: <Expected>' -ForEach @(
            @{ Versions = @('2.36-9+deb12u9', '2.36-9+deb12u10', '2.36-9+deb12u3'); Expected = '2.36-9+deb12u10' }
            @{ Versions = @('1.0-1', '1.0~rc1-1'); Expected = '1.0-1' }
            @{ Versions = @('1:1.0-1', '9.0-1'); Expected = '1:1.0-1' }
        ) {
            $specs = for ($i = 0; $i -lt $Versions.Count; $i++) {
                @{ Cve = "CVE-2023-100$i"; FixedVersion = $Versions[$i] }
            }

            $result = @(Invoke-ActionList -Finding (Get-FindingList -Spec $specs))

            $result.Count | Should -Be 1
            $result[0].TargetVersion | Should -Be $Expected
        }

        It 'keeps the same source package on two releases apart, each with its own target version' {
            $findings = Get-FindingList -Spec @(
                @{ Address = 'host01.example.test'; Ecosystem = 'Debian:12'; FixedVersion = '2.36-9+deb12u3' }
                @{ Address = 'host02.example.test'; Ecosystem = 'Ubuntu:22.04:LTS'; FixedVersion = '2.35-0ubuntu3.4' }
            )

            $result = @(Invoke-ActionList -Finding $findings)

            $result.Ecosystem | Should -Be @('Debian:12', 'Ubuntu:22.04:LTS')
            $result.TargetVersion | Should -Be @('2.36-9+deb12u3', '2.35-0ubuntu3.4')
        }

        It 'splits a package with fixed and unfixed CVEs, so the update only lists what it closes' {
            $findings = Get-FindingList -Spec @(
                @{ Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3' }
                @{ Cve = 'CVE-2010-4756'; FixedVersion = $null }
            )

            $result = @(Invoke-ActionList -Finding $findings)

            $result.Type | Should -Be @('Update', 'NoPatch')
            $result[0].Cves | Should -Be @('CVE-2023-4911')
            $result[1].Cves | Should -Be @('CVE-2010-4756')
            $result[1].TargetVersion | Should -BeExactly $null
        }

        It 'keeps a finding without a CVE visible, with its OSV ID' {
            $findings = Get-FindingList -Spec @{ Cve = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1'); FixedVersion = $null }

            $result = @(Invoke-ActionList -Finding $findings)

            $result.Count | Should -Be 1
            $result[0].Type | Should -Be 'NoPatch'
            $result[0].OtherIds | Should -Be @('DLA-4213-1')
        }

        It 'leaves NotAssessed findings out: there is nothing known to update' {
            $findings = Get-FindingList -Spec @(@{ Status = 'NotAssessed'; SourceName = 'local-tool' }, @{})

            $result = @(Invoke-ActionList -Finding $findings)

            $result.SourceName | Should -Be @('glibc')
        }

        It 'puts every Vulnerable finding in exactly one action, as the same object' {
            $findings = Get-FindingList -Spec @(
                @{ SourceName = 'openssl' }
                @{ SourceName = 'glibc' }
                @{ SourceName = 'glibc'; Cve = 'CVE-2010-4756'; FixedVersion = $null }
                @{ SourceName = 'openssl'; Address = 'host02.example.test' }
            )

            $inActions = @(Invoke-ActionList -Finding $findings | ForEach-Object { $_.Findings })

            $inActions.Count | Should -Be 4
            foreach ($finding in $findings) {
                @($inActions | Where-Object { [object]::ReferenceEquals($_, $finding) }).Count | Should -Be 1
            }
        }
    }

    Context 'the order' {
        It 'compares scores as numbers, highest first, whatever the type of the action' {
            $findings = Get-FindingList -Spec @(
                @{ SourceName = 'apt'; Score = 9.5 }
                @{ SourceName = 'bash'; Score = 100 }
                @{ SourceName = 'curl'; Score = 10.5; FixedVersion = $null }
                @{ SourceName = 'dpkg'; Score = 0 }
            )

            (Invoke-ActionList -Finding $findings).SourceName | Should -Be @('bash', 'curl', 'apt', 'dpkg')
        }

        It 'puts the action for the most hosts first when the score is the same, also with 10 against 9' {
            $specs = @(
                1..9 | ForEach-Object { @{ SourceName = 'apt'; Address = "host$_.example.test" } }
                1..10 | ForEach-Object { @{ SourceName = 'zlib'; Address = "host$_.example.test" } }
            )

            (Invoke-ActionList -Finding (Get-FindingList -Spec $specs)).SourceName | Should -Be @('zlib', 'apt')
        }

        It 'then orders by source package, a short name before a longer one' {
            $findings = Get-FindingList -Spec @(@{ SourceName = 'openssl' }, @{ SourceName = 'gcc-12' }, @{ SourceName = 'gcc' })

            (Invoke-ActionList -Finding $findings).SourceName | Should -Be @('gcc', 'gcc-12', 'openssl')
        }

        It 'then by ecosystem' {
            $findings = Get-FindingList -Spec @(
                @{ Address = 'host01.example.test'; Ecosystem = 'Ubuntu:22.04:LTS' }
                @{ Address = 'host02.example.test'; Ecosystem = 'Debian:12' }
            )

            (Invoke-ActionList -Finding $findings).Ecosystem | Should -Be @('Debian:12', 'Ubuntu:22.04:LTS')
        }

        It 'then puts the update before the action without a patch' {
            $findings = Get-FindingList -Spec @(@{ Cve = 'CVE-2010-4756'; FixedVersion = $null }, @{ Cve = 'CVE-2023-4911' })

            (Invoke-ActionList -Finding $findings).Type | Should -Be @('Update', 'NoPatch')
        }

        It 'gives the same order on a computer with Danish settings, where aa sorts after z' {
            $findings = Get-FindingList -Spec @(
                @{ SourceName = 'zlib'; Score = 9.5 }
                @{ SourceName = 'apt'; Score = 10.5 }
                @{ SourceName = 'aalib'; Score = 9.5 }
            )
            $before = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = 'da-DK'
                $result = Invoke-ActionList -Finding $findings
            } finally {
                [cultureinfo]::CurrentCulture = $before
            }

            $result.SourceName | Should -Be @('apt', 'aalib', 'zlib')
        }
    }

    Context 'the output' {
        It 'returns a List of HeadStart.Action objects' {
            $result = InModuleScope HeadStart -Parameters @{ Finding = @(Get-FindingList -Spec @{}) } {
                param($Finding)
                @{ List = (Get-HeadStartActionList -Finding $Finding) }
            }

            $result.List.GetType().Name | Should -Be 'List`1'
            $result.List.Count | Should -Be 1
            $result.List[0].PSObject.TypeNames[0] | Should -Be 'HeadStart.Action'
        }

        It 'returns an empty List, not $null, <When>' -ForEach @(
            @{ When = 'without findings'; Specs = @() }
            @{ When = 'when nothing is Vulnerable'; Specs = @(@{ Status = 'NotAssessed' }) }
        ) {
            $findings = @(if ($Specs.Count -gt 0) { Get-FindingList -Spec $Specs })

            $result = InModuleScope HeadStart -Parameters @{ Finding = $findings } {
                param($Finding)
                @{ List = (Get-HeadStartActionList -Finding $Finding) }
            }

            $null -eq $result.List | Should -BeFalse
            $result.List.Count | Should -Be 0
        }
    }

    Context 'parameter validation' {
        It 'refuses a Vulnerable finding without a score' {
            { Invoke-ActionList -Finding (Get-FindingList -Spec @(@{}, @{ Score = $null })) } |
                Should -Throw -ExpectedMessage '*Vulnerable finding has no score*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses a finding whose host has no ecosystem' {
            { Invoke-ActionList -Finding (Get-FindingList -Spec @{ Ecosystem = $null }) } |
                Should -Throw -ExpectedMessage '*no OSV ecosystem*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            { Invoke-ActionList -Finding @([PSCustomObject]@{ Status = 'Vulnerable'; Score = 50 }) } |
                Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses findings of $null' {
            { InModuleScope HeadStart { Get-HeadStartActionList -Finding $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
