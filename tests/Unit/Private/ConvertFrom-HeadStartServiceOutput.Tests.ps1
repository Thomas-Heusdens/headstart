# Tests for ConvertFrom-HeadStartServiceOutput: reads the list of running services and their packages.
# The fixtures in tests/Fixtures/services are real service lists of a Debian 12 container with
# systemd and of one without systemd.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-HeadStartServiceOutput' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs ConvertFrom-HeadStartServiceOutput inside the module.
        .DESCRIPTION
            Returns everything the function wrote to the output in Output (an array, so a test can
            check that there is exactly one result) and the errors written in Errors.
            ConvertFrom-HeadStartServiceOutput is private, so it runs inside the module.
        .PARAMETER Content
            The lines to read.
        .EXAMPLE
            Invoke-ServiceParser -Content "ssh.service`t/usr/sbin/sshd`topenssh-server"
            Returns one result with RunningPackages openssh-server and no errors.
        #>
        function script:Invoke-ServiceParser {
            param([AllowEmptyCollection()][string[]]$Content)

            InModuleScope HeadStart -Parameters @{ Lines = $Content } {
                param($Lines)
                $parseErrors = $null
                $output = @(ConvertFrom-HeadStartServiceOutput -Content $Lines -ErrorAction SilentlyContinue -ErrorVariable parseErrors)
                @{ Output = $output; Errors = @($parseErrors) }
            }
        }

        <#
        .SYNOPSIS
            Test helper: reads a saved RunningServices output from the fixtures.
        .PARAMETER Name
            File name in tests/Fixtures/services.
        .EXAMPLE
            Get-ServiceFixture -Name 'debian-12-systemd.txt'
        #>
        function script:Get-ServiceFixture {
            param([string]$Name)

            Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath "../../Fixtures/services/$Name")
        }
    }

    Context 'real output of Debian 12 with systemd' {
        BeforeAll {
            $script:debian = Invoke-ServiceParser -Content (Get-ServiceFixture -Name 'debian-12-systemd.txt')
        }

        It 'returns one hashtable with SystemdFound and RunningPackages, and writes no error' {
            $script:debian.Output.Count | Should -Be 1
            $script:debian.Output[0] | Should -BeOfType ([hashtable])
            ($script:debian.Output[0].Keys | Sort-Object) -join ',' | Should -Be 'RunningPackages,SystemdFound'
            $script:debian.Errors.Count | Should -Be 0
        }

        It 'says that systemd answered' {
            $script:debian.Output[0].SystemdFound | Should -BeTrue
        }

        It 'returns the packages of the running services, sorted and each once' {
            # Five services: systemd-journald and systemd-logind both come from systemd.
            $script:debian.Output[0].RunningPackages | Should -Be @('cron', 'dbus-daemon', 'openssh-server', 'systemd')
        }
    }

    Context 'real output of a host without systemd' {
        It 'says that systemd did not answer and returns no packages and no error' {
            $result = Invoke-ServiceParser -Content (Get-ServiceFixture -Name 'no-systemd.txt')

            $result.Output.Count | Should -Be 1
            $result.Output[0].SystemdFound | Should -BeFalse
            $result.Output[0].RunningPackages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
        }
    }

    Context 'service names, programs and owners' {
        It 'removes the architecture from a package name' {
            $result = Invoke-ServiceParser -Content "cron.service`t/usr/sbin/cron`tlibc6:amd64"

            $result.Output[0].RunningPackages | Should -Be @('libc6')
        }

        It 'returns every package when a program has several owners' {
            $result = Invoke-ServiceParser -Content "demo.service`t/usr/bin/demo`tdemo-common, demo-tools:i386"

            $result.Output[0].RunningPackages | Should -Be @('demo-common', 'demo-tools')
            $result.Errors.Count | Should -Be 0
        }

        It 'accepts the service name <Unit>' -ForEach @(
            @{ Unit = 'getty@tty1.service' }
            @{ Unit = 'systemd-fsck@dev-disk-by\x2duuid-0a1b.service' }
            @{ Unit = 'user-runtime-dir@1000.service' }
            @{ Unit = 'dbus-org.freedesktop.login1.service' }
        ) {
            $result = Invoke-ServiceParser -Content "$Unit`t/lib/systemd/systemd-logind`tsystemd"

            $result.Output[0].RunningPackages | Should -Be @('systemd')
            $result.Errors.Count | Should -Be 0
        }

        It 'skips a service without a program, without an error' {
            $lines = @("ssh.service`t/usr/sbin/sshd`topenssh-server", "generated.service`t`t")

            $result = Invoke-ServiceParser -Content $lines

            $result.Output[0].RunningPackages | Should -Be @('openssh-server')
            $result.Errors.Count | Should -Be 0
        }

        It 'skips a program that belongs to no package, without an error' {
            $lines = @("ssh.service`t/usr/sbin/sshd`topenssh-server", "app.service`t/opt/app/bin/app`t")

            $result = Invoke-ServiceParser -Content $lines

            $result.Output[0].RunningPackages | Should -Be @('openssh-server')
            $result.Errors.Count | Should -Be 0
        }

        It 'writes a verbose message for a program that belongs to no package' {
            $records = InModuleScope HeadStart {
                ConvertFrom-HeadStartServiceOutput -Content "app.service`t/opt/app/bin/app`t" -Verbose 4>&1
            }

            $verbose = @($records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] })
            $verbose.Count | Should -Be 1
            $verbose[0].Message | Should -BeLike '*app.service*/opt/app/bin/app*'
        }

        It 'returns an empty list when no running service belongs to a package' {
            $result = Invoke-ServiceParser -Content "app.service`t/opt/app/bin/app`t"

            $result.Output[0].SystemdFound | Should -BeTrue
            $result.Output[0].RunningPackages.Count | Should -Be 0
        }
    }

    Context 'empty output' {
        It 'skips empty lines anywhere in the output' {
            $lines = @('', "ssh.service`t/usr/sbin/sshd`topenssh-server", '   ', "cron.service`t/usr/sbin/cron`tcron", '')

            $result = Invoke-ServiceParser -Content $lines

            $result.Output[0].RunningPackages | Should -Be @('cron', 'openssh-server')
            $result.Errors.Count | Should -Be 0
        }

        It 'writes error HeadStartServiceOutputEmpty and returns nothing for <Case>' -ForEach @(
            @{ Case = 'an empty output'; Lines = @() }
            @{ Case = 'only empty lines'; Lines = @('', '  ') }
        ) {
            $result = Invoke-ServiceParser -Content $Lines

            $result.Output.Count | Should -Be 0
            $result.Errors.Count | Should -Be 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartServiceOutputEmpty,*'
            $result.Errors[0].Exception.Message | Should -BeLike '*unknown*'
        }
    }

    Context 'a line that is not a valid service line' {
        It 'writes error HeadStartServiceLineInvalid with the line number for <Case>' -ForEach @(
            @{ Case = 'too few fields'; Line = "ssh.service`t/usr/sbin/sshd"; Reason = 'expected 3 fields separated by tabs, found 2' }
            @{ Case = 'too many fields'; Line = "ssh.service`t/usr/sbin/sshd`topenssh-server`textra"; Reason = 'expected 3 fields separated by tabs, found 4' }
            @{ Case = 'the no-systemd marker between services'; Line = 'HEADSTART-NO-SYSTEMD'; Reason = 'expected 3 fields separated by tabs, found 1' }
            @{ Case = 'a unit that is not a service'; Line = "ssh.socket`t/usr/sbin/sshd`topenssh-server"; Reason = 'the service name is not valid' }
            @{ Case = 'a service name with a space'; Line = "my app.service`t/usr/sbin/sshd`topenssh-server"; Reason = 'the service name is not valid' }
            @{ Case = 'a service name with a command'; Line = "`$(reboot).service`t/usr/sbin/sshd`topenssh-server"; Reason = 'the service name is not valid' }
            @{ Case = 'a service name of 256 characters'; Line = "$('a' * 248).service`t/usr/sbin/sshd`topenssh-server"; Reason = 'the service name is not valid' }
            @{ Case = 'a program that is not an absolute path'; Line = "ssh.service`tusr/sbin/sshd`topenssh-server"; Reason = 'the program is not an absolute path' }
            @{ Case = 'a program with a space'; Line = "ssh.service`t/usr/sbin/sshd -D`topenssh-server"; Reason = 'the program is not an absolute path' }
            @{ Case = 'a package name in upper case'; Line = "ssh.service`t/usr/sbin/sshd`tOpenssh-server"; Reason = 'the package name is not valid' }
            @{ Case = 'a package name that starts with a hyphen'; Line = "ssh.service`t/usr/sbin/sshd`t-oProxyCommand=calc"; Reason = 'the package name is not valid' }
            @{ Case = 'an architecture in upper case'; Line = "ssh.service`t/usr/sbin/sshd`tlibc6:AMD64"; Reason = 'the package name is not valid' }
            @{ Case = 'an empty owner in a list'; Line = "ssh.service`t/usr/sbin/sshd`topenssh-server, "; Reason = 'the package name is not valid' }
            @{ Case = 'a package without a program'; Line = "ssh.service`t`topenssh-server"; Reason = 'a package is given without a program' }
        ) {
            $lines = @("cron.service`t/usr/sbin/cron`tcron", $Line)

            $result = Invoke-ServiceParser -Content $lines

            $result.Errors.Count | Should -Be 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartServiceLineInvalid,*'
            $result.Errors[0].Exception.Message | Should -BeLike "Line 2 of the service list is not a service line: $Reason.*"
        }

        It 'still returns the packages of the valid lines before and after it' {
            $lines = @("cron.service`t/usr/sbin/cron`tcron", 'not a service line', "ssh.service`t/usr/sbin/sshd`topenssh-server")

            $result = Invoke-ServiceParser -Content $lines

            $result.Output.Count | Should -Be 1
            $result.Output[0].SystemdFound | Should -BeTrue
            $result.Output[0].RunningPackages | Should -Be @('cron', 'openssh-server')
            $result.Errors.Count | Should -Be 1
        }

        It 'shows the line in the error without control characters and cut at 200 characters' {
            $line = "ssh.service`t/usr/sbin/sshd`e[31m" + ('x' * 300) + "`topenssh-server"

            $message = (Invoke-ServiceParser -Content $line).Errors[0].Exception.Message

            # Contains and EndsWith: in -BeLike, the [ of [31m would start a wildcard pattern.
            $message | Should -Not -Match '\p{Cc}'
            $message.Contains("Line: ssh.service /usr/sbin/sshd [31m$('x' * 50)") | Should -BeTrue
            $message.EndsWith('...') | Should -BeTrue
            $message.Contains('x' * 200) | Should -BeFalse
        }
    }

    Context 'parameter validation' {
        It 'rejects $null' {
            { InModuleScope HeadStart { ConvertFrom-HeadStartServiceOutput -Content $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
