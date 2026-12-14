# Tests for Get-HeadStartKevFactor: the KEV factor K of the score, 1 when the CVE is on the CISA
# KEV catalog, 0 when it is not, and 0.5 when that is not known.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartKevFactor' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one glibc finding and runs Get-HeadStartKevFactor on it.
        .DESCRIPTION
            The finding is CVE-2023-4911 in libc6 on host01, Vulnerable, with the given OnKev
            (none given: the factory's default), or without a CVE, or NotAssessed. The
            configuration has the defaults. Returns everything the function wrote to the output.
        .PARAMETER OnKev
            The OnKev value of the finding: Yes, No or Unknown. Leave it out to let the factory
            choose.
        .PARAMETER WithoutCve
            Builds a Vulnerable finding without a CVE.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .EXAMPLE
            Invoke-KevFactor -OnKev 'Yes'
            Returns 1.
        #>
        function script:Invoke-KevFactor {
            param(
                [string]$OnKev = '',
                [switch]$WithoutCve,
                [switch]$NotAssessed
            )

            $arguments = @{ OnKev = $OnKev; WithoutCve = [bool]$WithoutCve; NotAssessed = [bool]$NotAssessed }
            InModuleScope HeadStart -Parameters $arguments {
                param($OnKev, $WithoutCve, $NotAssessed)

                $config = Import-HeadStartConfig
                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                if ($NotAssessed) {
                    $finding = New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                } else {
                    $parameters = @{ Package = $package; Status = 'Vulnerable'; OsvIds = @('DSA-5514-1') }
                    if (-not $WithoutCve) {
                        $parameters['Cve'] = 'CVE-2023-4911'
                    }
                    if ($OnKev) {
                        $parameters['OnKev'] = $OnKev
                    }
                    $finding = New-HeadStartFinding @parameters
                }

                @(Get-HeadStartKevFactor -Finding $finding -Config $config)
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartKevFactor on a finding whose OnKev was changed after
            it was made.
        .DESCRIPTION
            The factory only allows Yes, No and Unknown, but a field of a finding can still be
            changed afterwards. This helper sets OnKev to the given value on a Vulnerable
            finding and runs the factor on it.
        .PARAMETER Value
            The value OnKev gets after the finding was made.
        .EXAMPLE
            Invoke-KevFactorWithChangedOnKev -Value $null
            Throws, because the factor does not guess.
        #>
        function script:Invoke-KevFactorWithChangedOnKev {
            param(
                [AllowNull()]
                [object]$Value
            )

            InModuleScope HeadStart -Parameters @{ Value = $Value } {
                param($Value)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1' -OnKev 'Yes'
                $finding.OnKev = $Value

                Get-HeadStartKevFactor -Finding $finding -Config (Import-HeadStartConfig)
            }
        }
    }

    Context 'a Vulnerable finding' {
        It 'returns one number of type double' {
            $result = Invoke-KevFactor -OnKev 'Yes'

            $result | Should -HaveCount 1
            $result[0] | Should -BeOfType [double]
        }

        It 'returns <Expected> for OnKev <OnKev>' -ForEach @(
            @{ OnKev = 'Yes'; Expected = 1.0 }
            @{ OnKev = 'No'; Expected = 0.0 }
            @{ OnKev = 'Unknown'; Expected = 0.5 }
        ) {
            $result = Invoke-KevFactor -OnKev $OnKev

            $result | Should -HaveCount 1
            $result[0] | Should -BeOfType [double]
            $result[0] | Should -Be $Expected
        }

        It 'returns 0.5 for a finding whose KEV status was never given, never 0' {
            $result = Invoke-KevFactor

            $result[0] | Should -Be 0.5
        }

        It 'returns 0.5 for a finding without a CVE, which cannot be on the catalog list' {
            $result = Invoke-KevFactor -WithoutCve

            $result[0] | Should -Be 0.5
        }
    }

    Context 'a finding whose OnKev was changed after it was made' {
        It 'refuses OnKev <Label> instead of guessing a value' -ForEach @(
            @{ Label = '$null'; Value = $null }
            @{ Label = 'Maybe'; Value = 'Maybe' }
            @{ Label = 'an empty text'; Value = '' }
            @{ Label = '$true'; Value = $true }
        ) {
            { Invoke-KevFactorWithChangedOnKev -Value $Value } |
                Should -Throw -ExpectedMessage '*OnKev*must be Yes, No or Unknown*' -ErrorId 'ParameterArgumentValidationError*'
        }
    }

    Context 'parameter validation' {
        It 'refuses a NotAssessed finding, which is not scored' {
            { Invoke-KevFactor -NotAssessed } |
                Should -Throw -ExpectedMessage '*NotAssessed*not scored*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            {
                InModuleScope HeadStart {
                    $notAFinding = [PSCustomObject]@{ Status = 'Vulnerable'; OnKev = 'Yes' }
                    Get-HeadStartKevFactor -Finding $notAFinding -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses a configuration that is not a HeadStart.Config' {
            {
                InModuleScope HeadStart {
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1' -OnKev 'Yes'
                    Get-HeadStartKevFactor -Finding $finding -Config ([PSCustomObject]@{ AssumedCvss = 7.0 })
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Config*'
        }

        It 'refuses a finding of $null' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartKevFactor -Finding $null -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses a configuration of $null' {
            {
                InModuleScope HeadStart {
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1' -OnKev 'Yes'
                    Get-HeadStartKevFactor -Finding $finding -Config $null
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
