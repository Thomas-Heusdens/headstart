# Tests for Get-HeadStartUsageFactor: the usage factor U of the score, 1 when the package runs a
# service, 0 when it does not, and 0.5 when that is not known.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartUsageFactor' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one openssh finding and runs Get-HeadStartUsageFactor on it.
        .DESCRIPTION
            The finding is CVE-2024-6387 in openssh-server on host01, Vulnerable or NotAssessed.
            Its package has the given Running (none given: the factory's default). The
            configuration has the defaults. Returns everything the function wrote to the output.
        .PARAMETER Running
            The Running value of the package: Yes, No or Unknown. Leave it out to let the
            factory choose.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .EXAMPLE
            Invoke-UsageFactor -Running 'Yes'
            Returns 1.
        #>
        function script:Invoke-UsageFactor {
            param(
                [string]$Running = '',
                [switch]$NotAssessed
            )

            $arguments = @{ Running = $Running; NotAssessed = [bool]$NotAssessed }
            InModuleScope HeadStart -Parameters $arguments {
                param($Running, $NotAssessed)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $parameters = @{
                    TargetHost    = $hostObject
                    Name          = 'openssh-server'
                    Version       = '1:9.2p1-2+deb12u2'
                    SourceName    = 'openssh'
                    SourceVersion = '1:9.2p1-2+deb12u2'
                }
                if ($Running) {
                    $parameters['Running'] = $Running
                }
                $package = New-HeadStartPackage @parameters

                if ($NotAssessed) {
                    $finding = New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                } else {
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2024-6387' -OsvIds 'DSA-5724-1'
                }

                @(Get-HeadStartUsageFactor -Finding $finding -Config (Import-HeadStartConfig))
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartUsageFactor on a finding whose package was changed
            after it was made.
        .DESCRIPTION
            The factory only allows Yes, No and Unknown, but a field of a package can still be
            changed afterwards. This helper sets Running to the given value and runs the factor.
        .PARAMETER Value
            The value Running gets after the package was made.
        .EXAMPLE
            Invoke-UsageFactorWithChangedRunning -Value $null
            Throws, because the factor does not guess.
        #>
        function script:Invoke-UsageFactorWithChangedRunning {
            param(
                [AllowNull()]
                [object]$Value
            )

            InModuleScope HeadStart -Parameters @{ Value = $Value } {
                param($Value)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'openssh-server' -Version '1:9.2p1-2+deb12u2' -SourceName 'openssh' -SourceVersion '1:9.2p1-2+deb12u2' -Running 'Yes'
                $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2024-6387' -OsvIds 'DSA-5724-1'
                $finding.Package.Running = $Value

                Get-HeadStartUsageFactor -Finding $finding -Config (Import-HeadStartConfig)
            }
        }
    }

    Context 'a Vulnerable finding' {
        It 'returns one double, <Expected>, for a package with Running <Running>' -ForEach @(
            @{ Running = 'Yes'; Expected = 1.0 }
            @{ Running = 'No'; Expected = 0.0 }
            @{ Running = 'Unknown'; Expected = 0.5 }
        ) {
            $result = Invoke-UsageFactor -Running $Running

            $result | Should -HaveCount 1
            $result[0] | Should -BeOfType [double]
            $result[0] | Should -Be $Expected
        }

        It 'returns 0.5 for a package whose Running was never given, never 0' {
            $result = Invoke-UsageFactor

            $result | Should -HaveCount 1
            $result[0] | Should -Be 0.5
        }
    }

    Context 'a package whose Running was changed after it was made' {
        It 'refuses Running <Label> instead of guessing a value' -ForEach @(
            @{ Label = '$null'; Value = $null }
            @{ Label = 'Maybe'; Value = 'Maybe' }
            @{ Label = 'an empty text'; Value = '' }
            @{ Label = '$true'; Value = $true }
            @{ Label = '$false'; Value = $false }
        ) {
            { Invoke-UsageFactorWithChangedRunning -Value $Value } |
                Should -Throw -ExpectedMessage '*Running*must be Yes, No or Unknown*' -ErrorId 'ParameterArgumentValidationError*'
        }
    }

    Context 'parameter validation' {
        It 'refuses a NotAssessed finding, which is not scored' {
            { Invoke-UsageFactor -Running 'Yes' -NotAssessed } |
                Should -Throw -ExpectedMessage '*NotAssessed*not scored*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            {
                InModuleScope HeadStart {
                    $notAFinding = [PSCustomObject]@{ Status = 'Vulnerable'; Package = [PSCustomObject]@{ Running = 'Yes' } }
                    Get-HeadStartUsageFactor -Finding $notAFinding -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses a configuration that is not a HeadStart.Config' {
            {
                InModuleScope HeadStart {
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $package = New-HeadStartPackage -TargetHost $hostObject -Name 'openssh-server' -Version '1:9.2p1-2+deb12u2' -SourceName 'openssh' -SourceVersion '1:9.2p1-2+deb12u2' -Running 'Yes'
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2024-6387' -OsvIds 'DSA-5724-1'
                    Get-HeadStartUsageFactor -Finding $finding -Config ([PSCustomObject]@{ AssumedCvss = 7.0 })
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Config*'
        }

        It 'refuses a finding of $null' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartUsageFactor -Finding $null -Config (Import-HeadStartConfig)
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses a configuration of $null' {
            {
                InModuleScope HeadStart {
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $package = New-HeadStartPackage -TargetHost $hostObject -Name 'openssh-server' -Version '1:9.2p1-2+deb12u2' -SourceName 'openssh' -SourceVersion '1:9.2p1-2+deb12u2' -Running 'Yes'
                    $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2024-6387' -OsvIds 'DSA-5724-1'
                    Get-HeadStartUsageFactor -Finding $finding -Config $null
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
