# Tests for Test-HeadStartHost: checks one host step by step (name, port, SSH login with
# os-release, operating system) and returns a new HeadStart.Host with a status and a reason.
# The three steps that touch the network (Resolve-HeadStartHostName, Test-Connection and
# Invoke-HeadStartSsh) are mocked; the os-release parser and the ecosystem check run for real
# on the saved os-release files in tests/Fixtures/os-release.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Test-HeadStartHost' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: creates HeadStart.Host objects and checks them inside the module.
        .DESCRIPTION
            New-HeadStartHost and Test-HeadStartHost are private functions, so both run inside
            the module. Each address in -Address becomes one host, and all hosts go through the
            pipeline into Test-HeadStartHost.
        .PARAMETER Address
            One or more host addresses to check.
        .PARAMETER TimeoutSeconds
            The time limit per step passed to Test-HeadStartHost.
        .PARAMETER CommandTimeoutSeconds
            The time limit for the ssh command passed to Test-HeadStartHost.
        .EXAMPLE
            Invoke-HostCheck -Address 'host01.example.test'
            Checks host01.example.test as scanuser on port 22 with time limits of 5 and 60 seconds.
        #>
        function script:Invoke-HostCheck {
            param(
                [string[]]$Address = @('host01.example.test'),
                [int]$TimeoutSeconds = 5,
                [int]$CommandTimeoutSeconds = 60
            )

            $parameters = @{ Addresses = $Address; Timeout = $TimeoutSeconds; CommandTimeout = $CommandTimeoutSeconds }
            InModuleScope HeadStart -Parameters $parameters {
                param($Addresses, $Timeout, $CommandTimeout)
                $Addresses |
                    ForEach-Object { New-HeadStartHost -Address $_ -Port 22 -User 'scanuser' } |
                    Test-HeadStartHost -TimeoutSeconds $Timeout -CommandTimeoutSeconds $CommandTimeout
            }
        }

        <#
        .SYNOPSIS
            Test helper: reads a saved os-release file from the fixtures.
        .PARAMETER Name
            File name in tests/Fixtures/os-release.
        .EXAMPLE
            Get-OsReleaseFixture -Name 'debian-12.os-release'
            Returns the lines of the saved Debian 12 os-release file.
        #>
        function script:Get-OsReleaseFixture {
            param([string]$Name)

            $path = Join-Path -Path $PSScriptRoot -ChildPath "../../Fixtures/os-release/$Name"
            Get-Content -LiteralPath $path
        }

        $script:debian12 = Get-OsReleaseFixture -Name 'debian-12.os-release'
        $script:ubuntu2204 = Get-OsReleaseFixture -Name 'ubuntu-22.04.os-release'
        $script:kali = Get-OsReleaseFixture -Name 'kali-rolling.os-release'
    }

    BeforeEach {
        # Every step succeeds unless a test replaces one of these mocks.
        $script:osRelease = $script:debian12
        Mock Resolve-HeadStartHostName -ModuleName HeadStart { [System.Net.IPAddress]'192.0.2.10' }
        Mock Test-Connection -ModuleName HeadStart { $true }
        Mock Invoke-HeadStartSsh -ModuleName HeadStart { $script:osRelease }
    }

    Context 'when every step succeeds' {
        It 'returns status Ready with the Debian release and its ecosystem' {
            $result = Invoke-HostCheck

            $result.Status | Should -Be 'Ready'
            $result.Reason | Should -BeNullOrEmpty
            $result.Os | Should -Be 'debian'
            $result.OsVersion | Should -Be '12'
            $result.Ecosystem | Should -Be 'Debian:12'
        }

        It 'returns status Ready with the Ubuntu LTS ecosystem' {
            $script:osRelease = $script:ubuntu2204

            $result = Invoke-HostCheck

            $result.Status | Should -Be 'Ready'
            $result.Os | Should -Be 'ubuntu'
            $result.OsVersion | Should -Be '22.04'
            $result.Ecosystem | Should -Be 'Ubuntu:22.04:LTS'
        }

        It 'returns a HeadStart.Host with the address, port and user of the input' {
            $result = Invoke-HostCheck

            $result.PSObject.TypeNames[0] | Should -Be 'HeadStart.Host'
            $result.Address | Should -Be 'host01.example.test'
            $result.Port | Should -Be 22
            $result.User | Should -Be 'scanuser'
        }

        It 'returns a new object and leaves the input host unchanged' {
            $outcome = InModuleScope HeadStart {
                $inputHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                $checked = Test-HeadStartHost -InputObject $inputHost -TimeoutSeconds 5 -CommandTimeoutSeconds 60
                @{ Input = $inputHost; Checked = $checked }
            }

            [object]::ReferenceEquals($outcome.Input, $outcome.Checked) | Should -BeFalse
            $outcome.Input.Status | Should -Be 'NotChecked'
            $outcome.Input.Ecosystem | Should -BeNullOrEmpty
            $outcome.Checked.Status | Should -Be 'Ready'
        }

        It 'passes the address and the time limit to the name lookup' {
            Invoke-HostCheck -TimeoutSeconds 7 | Out-Null

            Should -Invoke Resolve-HeadStartHostName -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Name -eq 'host01.example.test' -and $TimeoutSeconds -eq 7
            }
        }

        It 'tests the port once, with the address, the port and the time limit' {
            Invoke-HostCheck -TimeoutSeconds 7 | Out-Null

            Should -Invoke Test-Connection -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $TargetName -eq 'host01.example.test' -and $TcpPort -eq 22 -and $TimeoutSeconds -eq 7 -and $Count -eq 1 -and $Quiet
            }
        }

        It 'reads os-release over ssh with the address, port, user and both time limits' {
            Invoke-HostCheck -TimeoutSeconds 7 -CommandTimeoutSeconds 90 | Out-Null

            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Address -eq 'host01.example.test' -and $Port -eq 22 -and $User -eq 'scanuser' -and
                $Command -eq 'OsRelease' -and $ConnectTimeoutSeconds -eq 7 -and $CommandTimeoutSeconds -eq 90
            }
        }

        It 'passes the ssh configuration file to ssh' {
            InModuleScope HeadStart -Parameters @{ ConfigPath = "$TestDrive/ssh_config" } {
                param($ConfigPath)
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' |
                    Test-HeadStartHost -TimeoutSeconds 5 -CommandTimeoutSeconds 60 -SshConfigPath $ConfigPath | Out-Null
            }

            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $SshConfigPath -eq "$TestDrive/ssh_config" }
        }

        It 'checks every host that comes through the pipeline' {
            $result = @(Invoke-HostCheck -Address 'host01.example.test', '192.0.2.20')

            # ForEach-Object Address: $result.Address would find the Address() method of the array.
            $result.Count | Should -Be 2
            $result | ForEach-Object Address | Should -Be @('host01.example.test', '192.0.2.20')
            $result | ForEach-Object Status | Should -Be @('Ready', 'Ready')
        }

        It 'asks every step to stop on an error, so a failure is caught' {
            Invoke-HostCheck | Out-Null

            foreach ($command in 'Resolve-HeadStartHostName', 'Invoke-HeadStartSsh') {
                Should -Invoke $command -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                    $PesterBoundParameters['ErrorAction'] -eq 'Stop'
                }
            }
            Should -Invoke Test-Connection -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $PesterBoundParameters['ErrorAction'] -eq 'Stop'
            }
        }
    }

    Context 'when the host name cannot be resolved' {
        BeforeEach {
            # A mock does not receive the caller's -ErrorAction Stop, so it stops by itself, as the
            # real function does when it is called with -ErrorAction Stop.
            Mock Resolve-HeadStartHostName -ModuleName HeadStart {
                Write-Error -Message "Host name 'host01.example.test' could not be resolved: No such host is known." -ErrorId 'HeadStartNameNotResolved' -ErrorAction Stop
            }
        }

        It 'returns status NameNotResolved with the reason of the lookup' {
            $result = Invoke-HostCheck

            $result.Status | Should -Be 'NameNotResolved'
            $result.Reason | Should -Be "Host name 'host01.example.test' could not be resolved: No such host is known."
            $result.Os | Should -BeNullOrEmpty
            $result.Ecosystem | Should -BeNullOrEmpty
        }

        It 'skips the port check and ssh' {
            Invoke-HostCheck | Out-Null

            Should -Invoke Test-Connection -ModuleName HeadStart -Times 0 -Exactly
            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'writes no error: the failure is in the status' {
            # 2>&1 sends errors into the output, so they can be counted.
            $output = @(Invoke-HostCheck 2>&1)

            @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }).Count | Should -Be 0
            $output.Count | Should -Be 1
        }

        It 'still checks the next host in the pipeline' {
            Mock Resolve-HeadStartHostName -ModuleName HeadStart { [System.Net.IPAddress]'192.0.2.20' } -ParameterFilter {
                $Name -eq '192.0.2.20'
            }

            $result = @(Invoke-HostCheck -Address 'host01.example.test', '192.0.2.20')

            $result | ForEach-Object Status | Should -Be @('NameNotResolved', 'Ready')
        }
    }

    Context 'when the SSH port does not answer' {
        It 'returns status PortUnreachable with a reason that says what to check' {
            Mock Test-Connection -ModuleName HeadStart { $false }

            $result = Invoke-HostCheck -TimeoutSeconds 3

            $result.Status | Should -Be 'PortUnreachable'
            $result.Reason | Should -Be "Port 22 on 'host01.example.test' did not answer within 3 second(s). Check that the host is running, that SSH listens on port 22 and that no firewall blocks it."
        }

        It 'returns status PortUnreachable with the cause when the port check itself fails' {
            Mock Test-Connection -ModuleName HeadStart { throw 'The network is down.' }

            $result = Invoke-HostCheck

            $result.Status | Should -Be 'PortUnreachable'
            $result.Reason | Should -Be "Port 22 on 'host01.example.test' could not be checked: The network is down."
        }

        It 'skips ssh' {
            Mock Test-Connection -ModuleName HeadStart { $false }

            Invoke-HostCheck | Out-Null

            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 0 -Exactly
        }
    }

    Context 'when ssh fails' {
        It 'returns status <Status> for ssh error <ErrorId>' -ForEach @(
            @{ ErrorId = 'HeadStartSshNameNotResolved'; Status = 'NameNotResolved' }
            @{ ErrorId = 'HeadStartSshConnectFailed'; Status = 'PortUnreachable' }
            @{ ErrorId = 'HeadStartSshHostKeyRejected'; Status = 'LoginFailed' }
            @{ ErrorId = 'HeadStartSshLoginFailed'; Status = 'LoginFailed' }
            @{ ErrorId = 'HeadStartSshFailed'; Status = 'LoginFailed' }
            @{ ErrorId = 'HeadStartSshTimedOut'; Status = 'LoginFailed' }
            @{ ErrorId = 'HeadStartSshCommandFailed'; Status = 'NotSupported' }
        ) {
            $script:sshErrorId = $ErrorId
            Mock Invoke-HeadStartSsh -ModuleName HeadStart {
                Write-Error -Message "ssh failed. ssh: detail for $script:sshErrorId" -ErrorId $script:sshErrorId -ErrorAction Stop
            }

            $result = Invoke-HostCheck

            $result.Status | Should -Be $Status
            $result.Reason | Should -Be "ssh failed. ssh: detail for $ErrorId"
            $result.Ecosystem | Should -BeNullOrEmpty
        }

        It 'stops the run when the ssh program is missing' {
            Mock Invoke-HeadStartSsh -ModuleName HeadStart {
                throw 'The ssh program was not found. Install the OpenSSH client and make sure ssh is on the PATH, then start the run again.'
            }

            { Invoke-HostCheck } | Should -Throw '*ssh program was not found*'
        }
    }

    Context 'when the operating system is not supported' {
        It 'returns status NotSupported with the reason for an unsupported system' {
            $script:osRelease = $script:kali

            $result = Invoke-HostCheck

            $result.Status | Should -Be 'NotSupported'
            $result.Reason | Should -Be "Operating system 'kali' (like debian) is not supported. HeadStart scans Debian and Ubuntu only."
            $result.Os | Should -BeNullOrEmpty
            $result.OsVersion | Should -BeNullOrEmpty
            $result.Ecosystem | Should -BeNullOrEmpty
        }

        It 'returns status NotSupported when the os-release file is empty' {
            $script:osRelease = @()

            $result = Invoke-HostCheck

            $result.Status | Should -Be 'NotSupported'
            $result.Reason | Should -Be 'The os-release file has no ID, so the operating system is unknown. HeadStart scans Debian and Ubuntu only.'
        }
    }

    Context 'parameter validation' {
        It 'rejects an object that is not a HeadStart.Host' {
            {
                InModuleScope HeadStart {
                    Test-HeadStartHost -InputObject ([PSCustomObject]@{ Address = 'host01.example.test' }) -TimeoutSeconds 5 -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'MismatchedPSTypeName*'
        }

        It 'rejects an empty input' {
            { InModuleScope HeadStart { Test-HeadStartHost -InputObject $null -TimeoutSeconds 5 -CommandTimeoutSeconds 60 } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a time limit per step of <Timeout> seconds' -ForEach @(
            @{ Timeout = 0 }
            @{ Timeout = 61 }
        ) {
            {
                InModuleScope HeadStart -Parameters @{ Timeout = $Timeout } {
                    param($Timeout)
                    $inputHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                    Test-HeadStartHost -InputObject $inputHost -TimeoutSeconds $Timeout -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a command time limit of <Timeout> seconds' -ForEach @(
            @{ Timeout = 4 }
            @{ Timeout = 601 }
        ) {
            {
                InModuleScope HeadStart -Parameters @{ Timeout = $Timeout } {
                    param($Timeout)
                    $inputHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                    Test-HeadStartHost -InputObject $inputHost -TimeoutSeconds 5 -CommandTimeoutSeconds $Timeout
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
