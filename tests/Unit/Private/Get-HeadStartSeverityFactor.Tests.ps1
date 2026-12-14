# Tests for Get-HeadStartSeverityFactor: the severity factor S of the score, the CVSS score / 10,
# or the assumed CVSS / 10 for a finding without a score.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartSeverityFactor' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one glibc finding and runs Get-HeadStartSeverityFactor on it.
        .DESCRIPTION
            The finding is CVE-2023-4911 in libc6 on host01, Vulnerable, with the given CVSS
            score ($null for none), or NotAssessed. The configuration has the defaults, with the
            given AssumedCvss when there is one. Returns everything the function wrote to the
            output.
        .PARAMETER Cvss
            The CVSS score of the finding, or $null for a finding without a score.
        .PARAMETER AssumedCvss
            The AssumedCvss setting, or $null for the default.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .EXAMPLE
            Invoke-SeverityFactor -Cvss 7.8
            Returns 0.78.
        #>
        function script:Invoke-SeverityFactor {
            param(
                [Nullable[double]]$Cvss = $null,
                [Nullable[double]]$AssumedCvss = $null,
                [switch]$NotAssessed
            )

            $arguments = @{ Cvss = $Cvss; AssumedCvss = $AssumedCvss; NotAssessed = [bool]$NotAssessed }
            InModuleScope HeadStart -Parameters $arguments {
                param($Cvss, $AssumedCvss, $NotAssessed)

                $override = @{}
                if ($null -ne $AssumedCvss) {
                    $override['AssumedCvss'] = $AssumedCvss
                }
                $config = Import-HeadStartConfig -Override $override

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                if ($NotAssessed) {
                    $finding = New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                } else {
                    $parameters = @{ Package = $package; Status = 'Vulnerable'; Cve = 'CVE-2023-4911'; OsvIds = @('DSA-5514-1') }
                    if ($null -ne $Cvss) {
                        $parameters['Cvss'] = $Cvss
                        $parameters['CvssVersion'] = '3.1'
                    }
                    $finding = New-HeadStartFinding @parameters
                }

                @(Get-HeadStartSeverityFactor -Finding $finding -Config $config)
            }
        }
    }

    Context 'a finding with a CVSS score' {
        It 'returns one number of type double' {
            $result = Invoke-SeverityFactor -Cvss 7.8

            $result | Should -HaveCount 1
            $result[0] | Should -BeOfType [double]
        }

        It 'returns <Expected> for CVSS <Cvss>' -ForEach @(
            @{ Cvss = 7.8; Expected = 0.78 }
            @{ Cvss = 4.6; Expected = 0.46 }
            @{ Cvss = 10.0; Expected = 1.0 }
            @{ Cvss = 0.1; Expected = 0.01 }
        ) {
            $result = Invoke-SeverityFactor -Cvss $Cvss

            $result[0] | Should -Be $Expected
        }

        It 'returns 0 for CVSS 0, a real score, and does not use the assumed CVSS' {
            $result = Invoke-SeverityFactor -Cvss 0.0

            $result[0] | Should -Be 0.0
        }

        It 'ignores the assumed CVSS when the finding has a score' {
            $result = Invoke-SeverityFactor -Cvss 4.6 -AssumedCvss 9.0

            $result[0] | Should -Be 0.46
        }
    }

    Context 'a finding without a CVSS score' {
        It 'returns the default assumed CVSS 7.0 / 10' {
            $result = Invoke-SeverityFactor

            $result | Should -HaveCount 1
            $result[0] | Should -BeOfType [double]
            $result[0] | Should -Be 0.7
        }

        It 'returns the assumed CVSS <AssumedCvss> / 10 from the configuration' -ForEach @(
            @{ AssumedCvss = 5.5; Expected = 0.55 }
            @{ AssumedCvss = 10.0; Expected = 1.0 }
            @{ AssumedCvss = 0.0; Expected = 0.0 }
        ) {
            $result = Invoke-SeverityFactor -AssumedCvss $AssumedCvss

            $result[0] | Should -Be $Expected
        }
    }

    Context 'parameter validation' {
        It 'refuses a NotAssessed finding, which has no severity' {
            { Invoke-SeverityFactor -NotAssessed } |
                Should -Throw -ExpectedMessage '*NotAssessed*not scored*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            {
                InModuleScope HeadStart {
                    $notAFinding = [PSCustomObject]@{ Status = 'Vulnerable'; Cvss = 7.8 }
                    Get-HeadStartSeverityFactor -Finding $notAFinding -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses a configuration that is not a HeadStart.Config' {
            {
                InModuleScope HeadStart {
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1'
                    Get-HeadStartSeverityFactor -Finding $finding -Config ([PSCustomObject]@{ AssumedCvss = 7.0 })
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Config*'
        }

        It 'refuses a finding of $null' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartSeverityFactor -Finding $null -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
