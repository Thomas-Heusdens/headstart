# Tests for Invoke-HeadStartHostCollection: picks the collector for one host and turns a failure
# into a host with status CollectFailed. Get-HeadStartDebianPackage is mocked, so no ssh is needed.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartHostCollection' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartHostCollection inside the module for one Ready host.
        .DESCRIPTION
            Returns the input host, everything written to the output, and the errors and warnings
            taken from the streams with 2>&1 and 3>&1, so only what leaves the function is
            counted. Invoke-HeadStartHostCollection is private, so it runs inside the module.
        .PARAMETER Os
            The Os of the host; $null for a Ready host without Os.
        .EXAMPLE
            Invoke-HostCollection -Os 'debian'
            Collects host01.example.test as a Debian 12 host with the current mocks.
        #>
        function script:Invoke-HostCollection {
            param([AllowNull()][string]$Os = 'debian')

            InModuleScope HeadStart -Parameters @{ Os = $Os } {
                param($Os)
                $hostFields = @{ Address = 'host01.example.test'; Port = 2224; User = 'scanuser'; Status = 'Ready'; OsVersion = '12'; Ecosystem = 'Debian:12' }
                if ($Os) {
                    $hostFields['Os'] = $Os
                }
                $inputHost = New-HeadStartHost @hostFields
                $records = @(Invoke-HeadStartHostCollection -TargetHost $inputHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60 2>&1 3>&1)
                @{
                    Input    = $inputHost
                    Output   = @($records | Where-Object { $_ -is [hashtable] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                }
            }
        }
    }

    BeforeEach {
        # Three packages of the host it was given; the collector itself is tested on its own.
        Mock Get-HeadStartDebianPackage -ModuleName HeadStart {
            foreach ($name in @('bash', 'openssl', 'openssh-server')) {
                [PSCustomObject]@{ PSTypeName = 'HeadStart.Package'; Host = $TargetHost; Name = $name }
            }
        }
    }

    Context 'a host whose collector succeeds' {
        It 'returns one hashtable with Host and Packages, and writes no error' {
            $result = Invoke-HostCollection

            $result.Output.Count | Should -Be 1
            ($result.Output[0].Keys | Sort-Object) -join ',' | Should -Be 'Host,Packages'
            $result.Errors.Count | Should -Be 0
        }

        It 'returns the host object itself, unchanged' {
            $result = Invoke-HostCollection

            [object]::ReferenceEquals($result.Output[0].Host, $result.Input) | Should -BeTrue
            $result.Output[0].Host.Status | Should -Be 'Ready'
        }

        It 'returns the packages of the collector in a list' {
            $packages = (Invoke-HostCollection).Output[0].Packages

            $packages.GetType().FullName | Should -BeLike 'System.Collections.Generic.List*'
            $packages.Name | Should -Be @('bash', 'openssl', 'openssh-server')
        }

        It 'uses Get-HeadStartDebianPackage for Os <Os>, with the host and both time limits' -ForEach @(
            @{ Os = 'debian' }
            @{ Os = 'ubuntu' }
        ) {
            $result = Invoke-HostCollection -Os $Os

            Should -Invoke Get-HeadStartDebianPackage -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                [object]::ReferenceEquals($TargetHost, $result.Input) -and $ConnectTimeoutSeconds -eq 5 -and $CommandTimeoutSeconds -eq 60
            }
        }

        It 'passes the ssh configuration file to the collector' {
            InModuleScope HeadStart -Parameters @{ ConfigPath = "$TestDrive/ssh_config" } {
                param($ConfigPath)
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 2224 -User 'scanuser' -Status 'Ready' -Os 'debian' -OsVersion '12' -Ecosystem 'Debian:12'
                Invoke-HeadStartHostCollection -TargetHost $targetHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60 -SshConfigPath $ConfigPath | Out-Null
            }

            Should -Invoke Get-HeadStartDebianPackage -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $SshConfigPath -eq "$TestDrive/ssh_config" }
        }

        It 'passes the warnings of the collector on' {
            Mock Get-HeadStartDebianPackage -ModuleName HeadStart {
                Write-Warning -Message "Running services on 'host01.example.test' are unknown."
                [PSCustomObject]@{ PSTypeName = 'HeadStart.Package'; Host = $TargetHost; Name = 'bash' }
            }

            $result = Invoke-HostCollection

            $result.Warnings.Count | Should -Be 1
            $result.Output[0].Packages.Count | Should -Be 1
            $result.Output[0].Host.Status | Should -Be 'Ready'
        }
    }

    Context 'a host whose collector fails' {
        BeforeEach {
            Mock Get-HeadStartDebianPackage -ModuleName HeadStart {
                Write-Error -Message "The package list of 'host01.example.test' could not be read: ssh error for the test" -ErrorId 'HeadStartCollectFailed' -ErrorAction Stop
            }
        }

        It 'returns a new host with status CollectFailed and the reason of the collector' {
            $resultHost = (Invoke-HostCollection).Output[0].Host

            $resultHost.PSObject.TypeNames[0] | Should -Be 'HeadStart.Host'
            $resultHost.Status | Should -Be 'CollectFailed'
            $resultHost.Reason | Should -Be "The package list of 'host01.example.test' could not be read: ssh error for the test"
        }

        It 'keeps the address, port, user and operating system of the host' {
            $resultHost = (Invoke-HostCollection).Output[0].Host

            $resultHost.Address | Should -Be 'host01.example.test'
            $resultHost.Port | Should -Be 2224
            $resultHost.User | Should -Be 'scanuser'
            $resultHost.Os | Should -Be 'debian'
            $resultHost.OsVersion | Should -Be '12'
            $resultHost.Ecosystem | Should -Be 'Debian:12'
        }

        It 'does not change the input host' {
            $result = Invoke-HostCollection

            [object]::ReferenceEquals($result.Output[0].Host, $result.Input) | Should -BeFalse
            $result.Input.Status | Should -Be 'Ready'
            $result.Input.Reason | Should -BeNullOrEmpty
        }

        It 'returns an empty package list and writes no error' {
            $result = Invoke-HostCollection

            $result.Output[0].Packages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
        }
    }

    Context 'a host without a collector for its operating system' {
        It 'returns a new host with status CollectFailed for Os <Shown>, without calling a collector' -ForEach @(
            @{ Os = 'rocky'; Shown = 'rocky' }
            @{ Os = $null; Shown = 'unknown' }
        ) {
            $result = Invoke-HostCollection -Os $Os

            $result.Output[0].Host.Status | Should -Be 'CollectFailed'
            $result.Output[0].Host.Reason | Should -Be "HeadStart has no package collector for the operating system '$Shown' of 'host01.example.test'."
            $result.Output[0].Packages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
            Should -Invoke Get-HeadStartDebianPackage -ModuleName HeadStart -Times 0 -Exactly
        }
    }

    Context 'when ssh is not installed' {
        It 'stops the run' {
            Mock Get-HeadStartDebianPackage -ModuleName HeadStart {
                throw 'The ssh program was not found. Install the OpenSSH client and make sure ssh is on the PATH, then start the run again.'
            }

            { Invoke-HostCollection } | Should -Throw '*ssh program was not found*'
        }
    }

    Context 'parameter validation' {
        It 'rejects a host that is not Ready' {
            {
                InModuleScope HeadStart {
                    $failedHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'LoginFailed' -Reason 'Permission denied (publickey).'
                    Invoke-HeadStartHostCollection -TargetHost $failedHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            Should -Invoke Get-HeadStartDebianPackage -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'rejects an object that is not a HeadStart.Host' {
            {
                InModuleScope HeadStart {
                    $notAHost = [PSCustomObject]@{ Address = 'host01.example.test'; Port = 22; User = 'scanuser'; Status = 'Ready'; Os = 'debian' }
                    Invoke-HeadStartHostCollection -TargetHost $notAHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'MismatchedPSTypeName*'
        }

        It 'rejects <Name> = <Value>' -ForEach @(
            @{ Name = 'ConnectTimeoutSeconds'; Value = 0 }
            @{ Name = 'ConnectTimeoutSeconds'; Value = 61 }
            @{ Name = 'CommandTimeoutSeconds'; Value = 4 }
            @{ Name = 'CommandTimeoutSeconds'; Value = 601 }
        ) {
            {
                InModuleScope HeadStart -Parameters @{ Name = $Name; Value = $Value } {
                    param($Name, $Value)
                    $readyHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Os 'debian'
                    $limits = @{ ConnectTimeoutSeconds = 5; CommandTimeoutSeconds = 60 }
                    $limits[$Name] = $Value
                    Invoke-HeadStartHostCollection -TargetHost $readyHost @limits
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
