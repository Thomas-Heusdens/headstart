# Tests for New-HeadStartFinding: the factory for HeadStart.Finding objects.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'New-HeadStartFinding' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs New-HeadStartFinding inside the module.
        .DESCRIPTION
            Builds a test host and package (libc6 from source glibc), then calls
            New-HeadStartFinding with that package and the given parameters.
        .PARAMETER Parameters
            The parameters for New-HeadStartFinding, except Package, as a hashtable for splatting.
        .EXAMPLE
            Invoke-NewFinding -Parameters @{ Status = 'NotAssessed'; Explanation = 'Package unknown to OSV.' }
            Returns a NotAssessed finding for the test package.
        #>
        function script:Invoke-NewFinding {
            param([hashtable]$Parameters)

            InModuleScope HeadStart -Parameters @{ Splat = $Parameters } {
                param($Splat)
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                $package = New-HeadStartPackage -TargetHost $targetHost -Name 'libc6' -Version '2.36-9' `
                    -SourceName 'glibc' -SourceVersion '2.36-9'
                New-HeadStartFinding -Package $package @Splat
            }
        }

        $script:vulnerable = @{
            Status = 'Vulnerable'
            Cve    = 'CVE-2023-4911'
            OsvIds = @('DEBIAN-CVE-2023-4911', 'DSA-5514-1')
        }
    }

    Context 'with valid input' {
        It 'returns an object with PSTypeName HeadStart.Finding' {
            $result = Invoke-NewFinding -Parameters $script:vulnerable

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.Finding'
        }

        It 'has exactly the fields of the HeadStart.Finding contract, in order' {
            $result = Invoke-NewFinding -Parameters $script:vulnerable

            $result.PSObject.Properties.Name -join ',' |
                Should -Be 'Package,Status,Cve,OsvIds,FixedVersion,Cvss,CvssVersion,OnKev,Score,Explanation'
        }

        It 'keeps the HeadStart.Package it belongs to' {
            $result = Invoke-NewFinding -Parameters $script:vulnerable

            $result.Package.PSObject.TypeNames | Should -Contain 'HeadStart.Package'
            $result.Package.SourceName | Should -Be 'glibc'
        }

        It 'creates a Vulnerable finding with only the required fields' {
            $result = Invoke-NewFinding -Parameters $script:vulnerable

            $result.Status | Should -Be 'Vulnerable'
            $result.Cve | Should -Be 'CVE-2023-4911'
            $result.OsvIds | Should -Be @('DEBIAN-CVE-2023-4911', 'DSA-5514-1')
            $result.OnKev | Should -Be 'Unknown'
        }

        It 'leaves FixedVersion, Cvss, CvssVersion, Score and Explanation $null when they are not given' {
            $result = Invoke-NewFinding -Parameters $script:vulnerable

            $result.FixedVersion | Should -BeExactly $null
            $result.Cvss | Should -BeExactly $null
            $result.CvssVersion | Should -BeExactly $null
            $result.Score | Should -BeExactly $null
            $result.Explanation | Should -BeExactly $null
        }

        It 'sets every optional field of a ranked Vulnerable finding' {
            $parameters = $script:vulnerable.Clone()
            $parameters += @{
                FixedVersion = '2.36-9+deb12u3'
                Cvss         = 7.8
                CvssVersion  = '3.1'
                OnKev        = 'Yes'
                Score        = 79.0
                Explanation  = 'CVSS 7.8 (v3.1), on the KEV list, running unknown.'
            }

            $result = Invoke-NewFinding -Parameters $parameters

            $result.FixedVersion | Should -Be '2.36-9+deb12u3'
            $result.Cvss | Should -Be 7.8
            $result.CvssVersion | Should -Be '3.1'
            $result.OnKev | Should -Be 'Yes'
            $result.Score | Should -Be 79.0
            $result.Explanation | Should -Be 'CVSS 7.8 (v3.1), on the KEV list, running unknown.'
        }

        It 'accepts CVSS 0.0 and 10.0, the ends of the scale' -ForEach @(0.0, 10.0) {
            $parameters = $script:vulnerable.Clone()
            $parameters += @{ Cvss = $_; CvssVersion = '3.1' }

            (Invoke-NewFinding -Parameters $parameters).Cvss | Should -Be $_
        }

        It 'accepts CVSS version <_>' -ForEach @('2.0', '3.0', '3.1', '4.0') {
            $parameters = $script:vulnerable.Clone()
            $parameters += @{ Cvss = 5.0; CvssVersion = $_ }

            (Invoke-NewFinding -Parameters $parameters).CvssVersion | Should -Be $_
        }

        It 'creates a Vulnerable finding without a CVE, for an OSV record that names none' {
            $result = Invoke-NewFinding -Parameters @{ Status = 'Vulnerable'; OsvIds = @('DLA-4213-1') }

            $result.Status | Should -Be 'Vulnerable'
            $result.Cve | Should -BeExactly $null
            $result.OsvIds | Should -BeExactly @('DLA-4213-1')
            $result.OnKev | Should -Be 'Unknown'
        }

        It 'creates a NotAssessed finding with an explanation and nothing else' {
            $result = Invoke-NewFinding -Parameters @{ Status = 'NotAssessed'; Explanation = 'Package unknown to OSV.' }

            $result.Status | Should -Be 'NotAssessed'
            $result.Explanation | Should -Be 'Package unknown to OSV.'
            $result.Cve | Should -BeExactly $null
            $result.OsvIds | Should -BeExactly $null
            $result.Cvss | Should -BeExactly $null
            $result.OnKev | Should -BeExactly $null
            $result.Score | Should -BeExactly $null
        }
    }

    Context 'with invalid input' {
        It 'rejects a package object that is not a HeadStart.Package' {
            {
                InModuleScope HeadStart {
                    $notAPackage = [PSCustomObject]@{ Name = 'libc6'; Version = '2.36-9' }
                    New-HeadStartFinding -Package $notAPackage -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1'
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Package*'
        }

        It 'throws when a Vulnerable finding has no OsvIds' {
            $parameters = $script:vulnerable.Clone()
            $parameters.Remove('OsvIds')

            { Invoke-NewFinding -Parameters $parameters } | Should -Throw -ExpectedMessage '*needs OsvIds*'
        }

        It 'throws when a NotAssessed finding has <Name>' -ForEach @(
            @{ Name = 'Cve'; Value = 'CVE-2023-4911' }
            @{ Name = 'OsvIds'; Value = @('DSA-5514-1') }
            @{ Name = 'FixedVersion'; Value = '2.36-9+deb12u3' }
            @{ Name = 'Cvss'; Value = 7.8 }
            @{ Name = 'CvssVersion'; Value = '3.1' }
            @{ Name = 'OnKev'; Value = 'No' }
            @{ Name = 'Score'; Value = 50.0 }
        ) {
            $parameters = @{ Status = 'NotAssessed'; Explanation = 'Package unknown to OSV.' }
            $parameters[$Name] = $Value

            { Invoke-NewFinding -Parameters $parameters } | Should -Throw -ExpectedMessage "*cannot have $Name*"
        }

        It 'throws when a NotAssessed finding has no explanation' {
            { Invoke-NewFinding -Parameters @{ Status = 'NotAssessed' } } | Should -Throw -ExpectedMessage '*needs an explanation*'
        }

        It 'throws when <Given> is given without <Missing>' -ForEach @(
            @{ Given = 'Cvss'; Missing = 'CvssVersion'; Value = 7.8 }
            @{ Given = 'CvssVersion'; Missing = 'Cvss'; Value = '3.1' }
        ) {
            $parameters = $script:vulnerable.Clone()
            $parameters[$Given] = $Value

            { Invoke-NewFinding -Parameters $parameters } | Should -Throw -ExpectedMessage '*Cvss and CvssVersion*'
        }

        It 'throws when a score is given without an explanation' {
            $parameters = $script:vulnerable.Clone()
            $parameters['Score'] = 50.0

            { Invoke-NewFinding -Parameters $parameters } | Should -Throw -ExpectedMessage '*score needs an explanation*'
        }

        It 'rejects -Cvss $null instead of turning it into 0' {
            $parameters = $script:vulnerable.Clone()
            $parameters += @{ Cvss = $null; CvssVersion = '3.1' }

            { Invoke-NewFinding -Parameters $parameters } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an invalid value: <Name> = <Value>' -ForEach @(
            @{ Name = 'Status'; Value = 'Safe' }
            @{ Name = 'Cve'; Value = 'DSA-5514-1' }
            @{ Name = 'Cve'; Value = 'CVE-23-4911' }
            @{ Name = 'Cvss'; Value = -0.1 }
            @{ Name = 'Cvss'; Value = 10.1 }
            @{ Name = 'CvssVersion'; Value = '3' }
            @{ Name = 'OnKev'; Value = 'Maybe' }
            @{ Name = 'Score'; Value = 100.1 }
            @{ Name = 'Score'; Value = -1 }
            @{ Name = 'OsvIds'; Value = @() }
            @{ Name = 'FixedVersion'; Value = '' }
            @{ Name = 'Explanation'; Value = '' }
        ) {
            $parameters = $script:vulnerable.Clone()
            $parameters[$Name] = $Value

            { Invoke-NewFinding -Parameters $parameters } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
