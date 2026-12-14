# Tests for Get-HeadStartScore: the score of a finding, the weighted average of the severity, KEV
# and usage factors x 100. Every expected score is written out as a sum that can be checked by hand.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartScore' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one finding and runs Get-HeadStartScore on it.
        .DESCRIPTION
            The finding is CVE-2023-4911 in libc6 on host01, Vulnerable, with the given CVSS
            score, OnKev and Running, or NotAssessed. Returns everything the function wrote to
            the output.
        .PARAMETER Cvss
            The CVSS score of the finding, or $null for a finding without a score.
        .PARAMETER OnKev
            The OnKev value of the finding.
        .PARAMETER Running
            The Running value of the package.
        .PARAMETER Setting
            Settings that differ from the defaults, such as the weights.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .EXAMPLE
            Invoke-Score -Cvss 7.8 -OnKev 'Yes' -Running 'Unknown'
            Returns 79.
        #>
        function script:Invoke-Score {
            param(
                [Nullable[double]]$Cvss = $null,
                [string]$OnKev = 'No',
                [string]$Running = 'No',
                [hashtable]$Setting = @{},
                [switch]$NotAssessed
            )

            $arguments = @{ Cvss = $Cvss; OnKev = $OnKev; Running = $Running; Setting = $Setting; NotAssessed = [bool]$NotAssessed }
            InModuleScope HeadStart -Parameters $arguments {
                param($Cvss, $OnKev, $Running, $Setting, $NotAssessed)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9' -Running $Running
                if ($NotAssessed) {
                    $finding = New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                } else {
                    $parameters = @{ Package = $package; Status = 'Vulnerable'; Cve = 'CVE-2023-4911'; OsvIds = @('DSA-5514-1'); OnKev = $OnKev }
                    if ($null -ne $Cvss) {
                        $parameters['Cvss'] = $Cvss
                        $parameters['CvssVersion'] = '3.1'
                    }
                    $finding = New-HeadStartFinding @parameters
                }

                @(Get-HeadStartScore -Finding $finding -Config (Import-HeadStartConfig -Override $Setting))
            }
        }
    }

    Context 'with the default weights 0.5, 0.3 and 0.2' {
        It 'returns one number of type double' {
            $result = Invoke-Score -Cvss 7.8

            $result | Should -HaveCount 1
            $result[0] | Should -BeOfType [double]
        }

        It 'returns <Expected> for <Name>: <Sum>' -ForEach @(
            @{ Name = 'CVSS 7.8, on KEV, running unknown'; Cvss = 7.8; OnKev = 'Yes'; Running = 'Unknown'; Sum = '39 + 30 + 10'; Expected = 79.0 }
            @{ Name = 'CVSS 7.5, not on KEV, running'; Cvss = 7.5; OnKev = 'No'; Running = 'Yes'; Sum = '37.5 + 0 + 20'; Expected = 57.5 }
            @{ Name = 'not scored, not on KEV, not running'; Cvss = $null; OnKev = 'No'; Running = 'No'; Sum = '35 + 0 + 0'; Expected = 35.0 }
            @{ Name = 'not scored, KEV and running unknown'; Cvss = $null; OnKev = 'Unknown'; Running = 'Unknown'; Sum = '35 + 15 + 10'; Expected = 60.0 }
            @{ Name = 'the highest of everything'; Cvss = 10.0; OnKev = 'Yes'; Running = 'Yes'; Sum = '50 + 30 + 20'; Expected = 100.0 }
            @{ Name = 'the lowest of everything'; Cvss = 0.0; OnKev = 'No'; Running = 'No'; Sum = '0 + 0 + 0'; Expected = 0.0 }
        ) {
            $result = Invoke-Score -Cvss $Cvss -OnKev $OnKev -Running $Running

            $result[0] | Should -Be $Expected
        }
    }

    Context 'with other settings' {
        It 'returns <Expected> with usage weight 0.5 for <Name>: <Sum> / 1.3' -ForEach @(
            @{ Name = 'CVSS 7.8, on KEV, running unknown'; Cvss = 7.8; OnKev = 'Yes'; Running = 'Unknown'; Sum = '(39 + 30 + 25)'; Expected = 72.3 }
            @{ Name = 'CVSS 7.5, not on KEV, running'; Cvss = 7.5; OnKev = 'No'; Running = 'Yes'; Sum = '(37.5 + 0 + 50)'; Expected = 67.3 }
            @{ Name = 'not scored, not on KEV, not running'; Cvss = $null; OnKev = 'No'; Running = 'No'; Sum = '(35 + 0 + 0)'; Expected = 26.9 }
        ) {
            $result = Invoke-Score -Cvss $Cvss -OnKev $OnKev -Running $Running -Setting @{ ScoreWeightUsage = 0.5 }

            $result[0] | Should -Be $Expected
        }

        It 'returns <Expected> when only <Name> counts' -ForEach @(
            @{ Name = 'ScoreWeightSeverity'; Expected = 78.0 }
            @{ Name = 'ScoreWeightKev'; Expected = 100.0 }
            @{ Name = 'ScoreWeightUsage'; Expected = 50.0 }
        ) {
            $setting = @{ ScoreWeightSeverity = 0; ScoreWeightKev = 0; ScoreWeightUsage = 0 }
            $setting[$Name] = 1

            $result = Invoke-Score -Cvss 7.8 -OnKev 'Yes' -Running 'Unknown' -Setting $setting

            $result[0] | Should -Be $Expected
        }

        It 'gives the same score for weights in the same proportion' {
            $result = Invoke-Score -Cvss 7.8 -OnKev 'Yes' -Running 'Unknown' -Setting @{ ScoreWeightSeverity = 5; ScoreWeightKev = 3; ScoreWeightUsage = 2 }

            $result[0] | Should -Be 79.0
        }

        It 'uses the assumed CVSS from the configuration for a finding without a score' {
            $result = Invoke-Score -Cvss $null -Setting @{ AssumedCvss = 5.0 }

            $result[0] | Should -Be 25.0
        }
    }

    Context 'rounding to one decimal' {
        It 'rounds a score halfway between two values up: 100 x (1 x 0.01 + 1 x 0 + 2 x 0) / 4 = 0.25 gives 0.3' {
            $result = Invoke-Score -Cvss 0.1 -Setting @{ ScoreWeightSeverity = 1; ScoreWeightKev = 1; ScoreWeightUsage = 2 }

            $result[0] | Should -Be 0.3
        }

        It 'calculates exactly: 2.45 + 17.5 + 15 = 34.95 gives 35, where double arithmetic gives 34.9' {
            $setting = @{ ScoreWeightSeverity = 0.35; ScoreWeightKev = 0.35; ScoreWeightUsage = 0.3 }

            $result = Invoke-Score -Cvss 0.7 -OnKev 'Unknown' -Running 'Unknown' -Setting $setting

            $result[0] | Should -Be 35.0
        }
    }

    Context 'the factors' {
        It 'calls each factor once, with the finding and the settings' {
            Mock -ModuleName HeadStart Get-HeadStartSeverityFactor { 0.1 }
            Mock -ModuleName HeadStart Get-HeadStartKevFactor { 0.2 }
            Mock -ModuleName HeadStart Get-HeadStartUsageFactor { 0.4 }

            $result = Invoke-Score -Cvss 7.8

            # 100 x (0.5 x 0.1 + 0.3 x 0.2 + 0.2 x 0.4) = 5 + 6 + 8
            $result[0] | Should -Be 19.0
            foreach ($name in 'Get-HeadStartSeverityFactor', 'Get-HeadStartKevFactor', 'Get-HeadStartUsageFactor') {
                Should -Invoke -ModuleName HeadStart $name -Times 1 -Exactly -ParameterFilter { $Finding.Cve -eq 'CVE-2023-4911' -and $Config.AssumedCvss -eq 7.0 }
            }
        }
    }

    Context 'parameter validation' {
        It 'refuses a NotAssessed finding' {
            { Invoke-Score -NotAssessed } |
                Should -Throw -ExpectedMessage '*NotAssessed*no score*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartScore -Finding ([PSCustomObject]@{ Status = 'Vulnerable'; Cvss = 7.8 }) -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses a configuration that is not a HeadStart.Config' {
            {
                InModuleScope HeadStart {
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1'
                    Get-HeadStartScore -Finding $finding -Config ([PSCustomObject]@{ AssumedCvss = 7.0 })
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Config*'
        }

        It 'refuses a finding of $null' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartScore -Finding $null -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
