# Tests for Get-HeadStartDebianPackage: the collector for Debian and Ubuntu hosts.
# Invoke-HeadStartSsh is mocked per remote command: the mocks return the real dpkg-query output and
# service lists in tests/Fixtures/dpkg and tests/Fixtures/services, so no ssh and no network are
# needed. The two parsers are not mocked, so the tests also cover how the collector uses them.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartDebianPackage' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartDebianPackage inside the module for one Ready host.
        .DESCRIPTION
            Returns the host, the packages, the errors and the warnings, so a test can check all
            of them. Get-HeadStartDebianPackage is private, so it runs inside the module.

            The errors and warnings are taken from the streams with 2>&1 and 3>&1, so only what
            leaves the function is counted. -ErrorVariable would also collect the errors that the
            function catches and handles itself, such as the ssh error it turns into
            HeadStartCollectFailed.
        .EXAMPLE
            Invoke-Collector
            Collects the packages of host01.example.test with the current mocks.
        #>
        function script:Invoke-Collector {
            InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 2224 -User 'scanuser' -Status 'Ready' -Os 'debian' -OsVersion '12' -Ecosystem 'Debian:12'
                $records = @(Get-HeadStartDebianPackage -TargetHost $targetHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60 2>&1 3>&1)
                @{
                    Host     = $targetHost
                    Packages = @($records | Where-Object { $_.PSObject.TypeNames -contains 'HeadStart.Package' })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                }
            }
        }

        <#
        .SYNOPSIS
            Test helper: reads a saved fixture.
        .PARAMETER Path
            Path below tests/Fixtures, for example 'dpkg/debian-12.txt'.
        .EXAMPLE
            Get-Fixture -Path 'services/no-systemd.txt'
        #>
        function script:Get-Fixture {
            param([string]$Path)

            Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath "../../Fixtures/$Path")
        }

        <#
        .SYNOPSIS
            Test helper: the names of the packages with a given value of Running, sorted.
        .DESCRIPTION
            The caller wraps the call in @( ): a function that returns no names returns $null,
            and in strict mode $null has no Count.
        .PARAMETER Packages
            The collected packages.
        .PARAMETER Running
            Yes, No or Unknown.
        .EXAMPLE
            @(Select-PackageName -Packages $result.Packages -Running 'Yes')
        #>
        function script:Select-PackageName {
            param([object[]]$Packages, [string]$Running)

            $Packages | Where-Object Running -EQ $Running | ForEach-Object Name | Sort-Object
        }

        $script:debianPackages = Get-Fixture -Path 'dpkg/debian-12.txt'
        $script:debianServices = Get-Fixture -Path 'services/debian-12-systemd.txt'
    }

    BeforeEach {
        $script:dpkgLines = $script:debianPackages
        $script:serviceLines = $script:debianServices
        Mock Invoke-HeadStartSsh -ModuleName HeadStart -ParameterFilter { $Command -eq 'DpkgPackages' } { $script:dpkgLines }
        Mock Invoke-HeadStartSsh -ModuleName HeadStart -ParameterFilter { $Command -eq 'RunningServices' } { $script:serviceLines }
    }

    Context 'a host with systemd' {
        It 'returns one HeadStart.Package per installed package and writes no error or warning' {
            $result = Invoke-Collector

            $result.Packages.Count | Should -Be 132
            $result.Packages | ForEach-Object { $_.PSObject.TypeNames[0] | Should -Be 'HeadStart.Package' }
            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 0
        }

        It 'links every package to the host object itself, not a copy' {
            $result = Invoke-Collector

            $result.Packages | ForEach-Object {
                [object]::ReferenceEquals($_.Host, $result.Host) | Should -BeTrue
            }
        }

        It 'keeps the name, version and source package from dpkg' {
            $package = @((Invoke-Collector).Packages | Where-Object Name -EQ 'openssh-server')

            $package.Count | Should -Be 1
            $package[0].Version | Should -BeExactly '1:9.2p1-2+deb12u10'
            $package[0].SourceName | Should -BeExactly 'openssh'
            $package[0].SourceVersion | Should -BeExactly '1:9.2p1-2+deb12u10'
        }

        It 'sets Running Yes for the packages that run a service and No for the others' {
            $result = Invoke-Collector

            @(Select-PackageName -Packages $result.Packages -Running 'Yes') | Should -Be @('cron', 'dbus-daemon', 'openssh-server', 'systemd')
            @(Select-PackageName -Packages $result.Packages -Running 'No').Count | Should -Be 128
            @(Select-PackageName -Packages $result.Packages -Running 'Unknown').Count | Should -Be 0
        }

        It 'runs each remote command once, with the address, port and user of the host and both time limits' {
            Invoke-Collector | Out-Null

            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Command -eq 'DpkgPackages' -and $Address -eq 'host01.example.test' -and $Port -eq 2224 -and
                $User -eq 'scanuser' -and $ConnectTimeoutSeconds -eq 5 -and $CommandTimeoutSeconds -eq 60
            }
            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Command -eq 'RunningServices' -and $Address -eq 'host01.example.test' -and $Port -eq 2224 -and
                $User -eq 'scanuser' -and $ConnectTimeoutSeconds -eq 5 -and $CommandTimeoutSeconds -eq 60
            }
        }
    }

    Context 'with an ssh configuration file' {
        It 'passes the file to both ssh calls' {
            InModuleScope HeadStart -Parameters @{ ConfigPath = "$TestDrive/ssh_config" } {
                param($ConfigPath)
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 2224 -User 'scanuser' -Status 'Ready' -Os 'debian' -OsVersion '12' -Ecosystem 'Debian:12'
                Get-HeadStartDebianPackage -TargetHost $targetHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60 -SshConfigPath $ConfigPath | Out-Null
            }

            foreach ($name in 'DpkgPackages', 'RunningServices') {
                Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Command -eq $name -and $SshConfigPath -eq "$TestDrive/ssh_config" }
            }
        }
    }

    Context 'a host without systemd' {
        It 'sets Running Unknown for every package and warns once, without an error' {
            $script:serviceLines = Get-Fixture -Path 'services/no-systemd.txt'

            $result = Invoke-Collector

            $result.Packages.Count | Should -Be 132
            @(Select-PackageName -Packages $result.Packages -Running 'Unknown').Count | Should -Be 132
            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -Be "Running services on 'host01.example.test' (port 2224) are unknown, because the host does not run systemd. Every package gets Running Unknown."
        }
    }

    Context 'when the service list cannot be read: <Case>' -ForEach @(
        @{ Case = 'ssh times out'; SshErrorId = 'HeadStartSshTimedOut'; Lines = $null; Fragment = 'ssh error for the test' }
        @{ Case = 'systemctl fails'; SshErrorId = 'HeadStartSshCommandFailed'; Lines = $null; Fragment = 'ssh error for the test' }
        @{ Case = 'an invalid line'; SshErrorId = $null; Lines = @("ssh.service`t/usr/sbin/sshd`tOpenssh-server"); Fragment = 'Line 1 of the service list is not a service line' }
        @{ Case = 'an empty list'; SshErrorId = $null; Lines = @(); Fragment = 'The service list is empty' }
    ) {
        BeforeEach {
            if ($SshErrorId) {
                $script:sshErrorId = $SshErrorId
                Mock Invoke-HeadStartSsh -ModuleName HeadStart -ParameterFilter { $Command -eq 'RunningServices' } {
                    Write-Error -Message 'ssh error for the test' -ErrorId $script:sshErrorId -ErrorAction Stop
                }
            } else {
                $script:serviceLines = $Lines
            }
        }

        It 'still returns every package, with Running Unknown' {
            $result = Invoke-Collector

            $result.Packages.Count | Should -Be 132
            @(Select-PackageName -Packages $result.Packages -Running 'Unknown').Count | Should -Be 132
            $result.Errors.Count | Should -Be 0
        }

        It 'warns once with the host and the reason' {
            $warnings = (Invoke-Collector).Warnings

            $warnings.Count | Should -Be 1
            $warnings[0].Message | Should -BeLike "Running services on 'host01.example.test' (port 2224) are unknown, so every package gets Running Unknown: $Fragment*"
        }
    }

    Context 'when the package list cannot be read: <Case>' -ForEach @(
        @{ Case = 'ssh cannot connect'; SshErrorId = 'HeadStartSshConnectFailed'; Lines = $null; Fragment = 'ssh error for the test' }
        @{ Case = 'ssh times out'; SshErrorId = 'HeadStartSshTimedOut'; Lines = $null; Fragment = 'ssh error for the test' }
        @{ Case = 'dpkg-query fails'; SshErrorId = 'HeadStartSshCommandFailed'; Lines = $null; Fragment = 'ssh error for the test' }
        @{ Case = 'an invalid line'; SshErrorId = $null; Lines = @("ii `tbash`t5.2.15-2+b7`tbash`t5.2.15-2", 'not a package line'); Fragment = 'Line 2 of the dpkg-query output is not a package line' }
        @{ Case = 'no installed packages'; SshErrorId = $null; Lines = @(); Fragment = 'dpkg-query listed no installed packages' }
    ) {
        BeforeEach {
            if ($SshErrorId) {
                $script:sshErrorId = $SshErrorId
                Mock Invoke-HeadStartSsh -ModuleName HeadStart -ParameterFilter { $Command -eq 'DpkgPackages' } {
                    Write-Error -Message 'ssh error for the test' -ErrorId $script:sshErrorId -ErrorAction Stop
                }
            } else {
                $script:dpkgLines = $Lines
            }
        }

        It 'writes error HeadStartCollectFailed with the host and the reason, and returns no package' {
            $result = Invoke-Collector

            $result.Packages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCollectFailed,*'
            $result.Errors[0].Exception.Message | Should -BeLike "The package list of 'host01.example.test' could not be read: $Fragment*"
        }

        It 'gives the host as the target of the error' {
            $result = Invoke-Collector

            [object]::ReferenceEquals($result.Errors[0].TargetObject, $result.Host) | Should -BeTrue
        }

        It 'does not ask for the running services' {
            Invoke-Collector | Out-Null

            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 0 -Exactly -ParameterFilter { $Command -eq 'RunningServices' }
        }
    }

    Context 'when ssh is not installed' {
        It 'stops the run' {
            Mock Invoke-HeadStartSsh -ModuleName HeadStart -ParameterFilter { $Command -eq 'DpkgPackages' } {
                throw 'The ssh program was not found. Install the OpenSSH client and make sure ssh is on the PATH, then start the run again.'
            }

            { Invoke-Collector } | Should -Throw '*ssh program was not found*'
        }
    }

    Context 'parameter validation' {
        It 'rejects a host that is not Ready' {
            {
                InModuleScope HeadStart {
                    $failedHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'LoginFailed' -Reason 'Permission denied (publickey).'
                    Get-HeadStartDebianPackage -TargetHost $failedHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            Should -Invoke Invoke-HeadStartSsh -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'rejects an object that is not a HeadStart.Host' {
            {
                InModuleScope HeadStart {
                    $notAHost = [PSCustomObject]@{ Address = 'host01.example.test'; Port = 22; User = 'scanuser'; Status = 'Ready' }
                    Get-HeadStartDebianPackage -TargetHost $notAHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60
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
                    $readyHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready'
                    $limits = @{ ConnectTimeoutSeconds = 5; CommandTimeoutSeconds = 60 }
                    $limits[$Name] = $Value
                    Get-HeadStartDebianPackage -TargetHost $readyHost @limits
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
