# Tests for Invoke-HeadStartSsh: runs one fixed command on a host over ssh and classifies failures.
# Invoke-HeadStartProcess is mocked: the mock returns real ssh results saved in
# tests/Fixtures/ssh/SshResults.psd1, so no ssh program and no network are needed.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartSsh' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartSsh inside the module.
        .DESCRIPTION
            Invoke-HeadStartSsh is a private function, so it can only be called inside the module.
            The default parameters reach the lab host; Parameters adds to or replaces them.
        .PARAMETER Parameters
            Parameters for Invoke-HeadStartSsh, as a hashtable for splatting.
        .EXAMPLE
            Invoke-Ssh -Parameters @{ ErrorAction = 'Stop' }
            Runs the os-release command on host01.example.test and stops on an error.
        #>
        function script:Invoke-Ssh {
            param([hashtable]$Parameters = @{})

            $splat = @{
                Address               = 'host01.example.test'
                Port                  = 2222
                User                  = 'scanuser'
                Command               = 'OsRelease'
                ConnectTimeoutSeconds = 5
                CommandTimeoutSeconds = 60
            }
            foreach ($key in $Parameters.Keys) {
                $splat[$key] = $Parameters[$key]
            }

            InModuleScope HeadStart -Parameters @{ Splat = $splat } {
                param($Splat)
                Invoke-HeadStartSsh @Splat
            }
        }

        <#
        .SYNOPSIS
            Test helper: returns the error that Invoke-HeadStartSsh writes, or 'no error'.
        .DESCRIPTION
            Runs the function with -ErrorAction Stop and catches the error record.
        .PARAMETER Parameters
            Extra parameters for Invoke-HeadStartSsh.
        .EXAMPLE
            Get-SshError
            Returns the error record of the current mock.
        #>
        function script:Get-SshError {
            param([hashtable]$Parameters = @{})

            $Parameters['ErrorAction'] = 'Stop'
            try {
                Invoke-Ssh -Parameters $Parameters | Out-Null
                'no error'
            } catch {
                $_
            }
        }

        <#
        .SYNOPSIS
            Test helper: turns a saved ssh result into the hashtable Invoke-HeadStartProcess returns.
        .PARAMETER Result
            One entry of SshResults.psd1: ExitCode, Output and Error.
        .PARAMETER TimedOut
            Return a result of a program that was stopped at the time limit.
        .EXAMPLE
            ConvertTo-ProcessResult -Result $script:results.Success
            Returns the os-release lines as Output with ExitCode 0.
        #>
        function script:ConvertTo-ProcessResult {
            param([hashtable]$Result, [switch]$TimedOut)

            if ($TimedOut) {
                return @{ Output = [string[]]@(); Error = [string[]]@(); ExitCode = $null; TimedOut = $true }
            }
            @{
                Output   = [string[]]@($Result.Output)
                Error    = [string[]]@($Result.Error)
                ExitCode = $Result.ExitCode
                TimedOut = $false
            }
        }

        $fixturePath = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/ssh/SshResults.psd1'
        $script:results = Import-PowerShellDataFile -LiteralPath $fixturePath
    }

    Context 'when the command succeeds' {
        BeforeAll {
            Mock Invoke-HeadStartProcess -ModuleName HeadStart {
                $script:processArguments = $ArgumentList
                ConvertTo-ProcessResult -Result $script:results.Success
            }
        }

        It 'returns the output lines of the command' {
            $result = @(Invoke-Ssh)

            $result.Count | Should -Be 9
            $result | ForEach-Object { $_ | Should -BeOfType ([string]) }
            $result[5] | Should -BeExactly 'ID=debian'
        }

        It 'runs the ssh program once with the command time limit' {
            Invoke-Ssh -Parameters @{ CommandTimeoutSeconds = 90 } | Out-Null

            Should -Invoke Invoke-HeadStartProcess -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $FilePath -eq 'ssh' -and $TimeoutSeconds -eq 90
            }
        }

        It 'passes the fixed options, the host and the fixed command as separate arguments' {
            Invoke-Ssh -Parameters @{ ConnectTimeoutSeconds = 7 } | Out-Null

            $script:processArguments | Should -Be @(
                '-o', 'BatchMode=yes'
                '-o', 'ConnectTimeout=7'
                '-p', '2222'
                '-l', 'scanuser'
                '--', 'host01.example.test'
                'cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release'
            )
        }

        It 'passes SshConfigPath with -F as one argument, and keeps the fixed options' {
            $configPath = Join-Path -Path $TestDrive -ChildPath 'ssh config'

            Invoke-Ssh -Parameters @{ SshConfigPath = $configPath } | Out-Null

            $script:processArguments | Should -Be @(
                '-F', $configPath
                '-o', 'BatchMode=yes'
                '-o', 'ConnectTimeout=5'
                '-p', '2222'
                '-l', 'scanuser'
                '--', 'host01.example.test'
                'cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release'
            )
        }

        It 'does not pass -F when SshConfigPath is empty' {
            Invoke-Ssh -Parameters @{ SshConfigPath = '' } | Out-Null

            $script:processArguments | Should -Not -Contain '-F'
        }

        It 'sends the fixed dpkg-query command for DpkgPackages' {
            Invoke-Ssh -Parameters @{ Command = 'DpkgPackages' } | Out-Null

            $script:processArguments[-1] | Should -BeExactly 'dpkg-query -W -f ''${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n'''
        }

        It 'sends the fixed service script for RunningServices, with LF line endings only' {
            $expected = @'
if [ ! -d /run/systemd/system ]; then
    echo 'HEADSTART-NO-SYSTEMD'
    exit 0
fi
units=$(systemctl list-units --type=service --state=running --no-legend --plain) || exit 1
printf '%s\n' "$units" | while read -r unit rest; do
    [ -n "$unit" ] || continue
    program=$(systemctl show --property=ExecStart --value -- "$unit" | sed -n 's/^{ path=\([^ ;]*\) .*/\1/p' | head -n 1)
    owner=''
    if [ -n "$program" ]; then
        owner=$(dpkg-query -S -- "$program" 2>/dev/null | grep -v '^diversion ' | head -n 1 | sed 's/: \/.*$//')
        if [ -z "$owner" ]; then
            case $program in
                /usr/*) other=${program#/usr} ;;
                *) other=/usr$program ;;
            esac
            owner=$(dpkg-query -S -- "$other" 2>/dev/null | grep -v '^diversion ' | head -n 1 | sed 's/: \/.*$//')
        fi
    fi
    printf '%s\t%s\t%s\n' "$unit" "$program" "$owner"
done
'@

            Invoke-Ssh -Parameters @{ Command = 'RunningServices' } | Out-Null

            # A carriage return would end up in the shell commands on the host.
            $script:processArguments[-1].Contains("`r") | Should -BeFalse
            $script:processArguments[-1] | Should -BeExactly ($expected -replace "`r", '')
        }

        It 'passes an IPv6 address after --' {
            Invoke-Ssh -Parameters @{ Address = '2001:db8::10' } | Out-Null

            $script:processArguments[8..9] | Should -Be @('--', '2001:db8::10')
        }

        It 'writes no error' {
            Get-SshError | Should -Be 'no error'
        }
    }

    Context 'when the command succeeds with a warning on standard error' {
        BeforeAll {
            Mock Invoke-HeadStartProcess -ModuleName HeadStart {
                $result = $script:results.Success.Clone()
                $result.Error = @('** WARNING: connection is not using a post-quantum key exchange algorithm.')
                ConvertTo-ProcessResult -Result $result
            }
        }

        It 'returns the output and writes no error' {
            @(Invoke-Ssh).Count | Should -Be 9
            Get-SshError | Should -Be 'no error'
        }
    }

    Context 'when ssh fails: <Case>' -ForEach @(
        @{ Case = 'LoginWrongKey'; ErrorId = 'HeadStartSshLoginFailed'; Fragments = @("ssh could not log in to 'host01.example.test' as 'scanuser' with a key.", 'authorized_keys', 'ssh: scanuser@host01.example.test: Permission denied (publickey).') }
        @{ Case = 'LoginWrongUser'; ErrorId = 'HeadStartSshLoginFailed'; Fragments = @("ssh could not log in to 'host01.example.test' as 'scanuser' with a key.", 'Permission denied (publickey).') }
        @{ Case = 'HostKeyUnknown'; ErrorId = 'HeadStartSshHostKeyRejected'; Fragments = @("The SSH host key of 'host01.example.test' on port 2222 is not known on this computer", 'fingerprint', 'ssh: Host key verification failed.') }
        @{ Case = 'HostKeyChanged'; ErrorId = 'HeadStartSshHostKeyRejected'; Fragments = @("The SSH host key of 'host01.example.test' on port 2222 has changed", 'man-in-the-middle', 'ssh: Host key verification failed.') }
        @{ Case = 'ConnectionRefused'; ErrorId = 'HeadStartSshConnectFailed'; Fragments = @("ssh could not connect to 'host01.example.test' on port 2222.", 'firewall', 'Connection refused') }
        @{ Case = 'ConnectionTimedOut'; ErrorId = 'HeadStartSshConnectFailed'; Fragments = @("ssh could not connect to 'host01.example.test' on port 2222.", 'ssh: connect to host 192.0.2.1 port 22: Connection timed out') }
        @{ Case = 'NameNotResolved'; ErrorId = 'HeadStartSshNameNotResolved'; Fragments = @("ssh could not resolve the host name 'host01.example.test'.", 'DNS', 'No such host is known.') }
        @{ Case = 'RemoteCommandFailed'; ErrorId = 'HeadStartSshCommandFailed'; Fragments = @("The command OsRelease on 'host01.example.test' ended with exit code 1.", 'ssh: cat: /etc/no-such-file: No such file or directory') }
    ) {
        BeforeAll {
            $script:currentResult = $script:results[$Case]
            Mock Invoke-HeadStartProcess -ModuleName HeadStart { ConvertTo-ProcessResult -Result $script:currentResult }
        }

        It 'writes error <ErrorId>' {
            (Get-SshError).FullyQualifiedErrorId | Should -BeLike "$ErrorId,*"
        }

        It 'gives a reason that names the host, says what to check and repeats the ssh message' {
            $message = (Get-SshError).Exception.Message

            foreach ($fragment in $Fragments) {
                $message | Should -BeLike "*$fragment*"
            }
            $message | Should -Not -BeLike '*ssh: ssh:*'
        }

        It 'does not stop the caller and returns nothing' {
            $result = Invoke-Ssh -Parameters @{ ErrorAction = 'SilentlyContinue' }

            $result | Should -BeNullOrEmpty
        }
    }

    Context 'when ssh does not finish within the command time limit' {
        BeforeAll {
            Mock Invoke-HeadStartProcess -ModuleName HeadStart { ConvertTo-ProcessResult -TimedOut }
        }

        It 'writes error HeadStartSshTimedOut' {
            (Get-SshError).FullyQualifiedErrorId | Should -BeLike 'HeadStartSshTimedOut,*'
        }

        It 'gives a reason with the host, the port, the command, the time limit and what to do' {
            $message = (Get-SshError -Parameters @{ CommandTimeoutSeconds = 45 }).Exception.Message

            $message | Should -Be "ssh to 'host01.example.test' on port 2222 did not finish the command OsRelease within 45 second(s), so it was stopped. Check that the host is not overloaded and that the network is stable, or raise CommandTimeoutSeconds."
        }

        It 'does not stop the caller and returns nothing' {
            $result = Invoke-Ssh -Parameters @{ ErrorAction = 'SilentlyContinue' }

            $result | Should -BeNullOrEmpty
        }
    }

    Context 'when ssh fails in another way' {
        It 'writes HeadStartSshFailed with the ssh message' {
            $script:currentResult = @{ ExitCode = 255; Output = @(); Error = @('Received disconnect from 192.0.2.10 port 22:2: Too many authentication failures') }
            Mock Invoke-HeadStartProcess -ModuleName HeadStart { ConvertTo-ProcessResult -Result $script:currentResult }

            $caught = Get-SshError

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartSshFailed,*'
            $caught.Exception.Message | Should -BeLike "ssh to 'host01.example.test' on port 2222 failed.*Too many authentication failures"
        }

        It 'says that ssh gave no reason when standard error is empty' {
            $script:currentResult = @{ ExitCode = 255; Output = @(); Error = @() }
            Mock Invoke-HeadStartProcess -ModuleName HeadStart { ConvertTo-ProcessResult -Result $script:currentResult }

            (Get-SshError).Exception.Message | Should -BeLike '*ssh gave no reason*'
        }

        It 'removes control characters from the ssh message and cuts it at 200 characters' {
            $long = "`e[31mred`e[0m " + ('x' * 300)
            $script:currentResult = @{ ExitCode = 255; Output = @(); Error = @($long) }
            Mock Invoke-HeadStartProcess -ModuleName HeadStart { ConvertTo-ProcessResult -Result $script:currentResult }

            $message = (Get-SshError).Exception.Message

            $message | Should -Not -Match '\p{Cc}'
            $message | Should -BeLike "*$('x' * 150)...*"
            $message | Should -Not -BeLike "*$('x' * 201)*"
        }
    }

    Context 'when ssh is not installed' {
        BeforeAll {
            Mock Invoke-HeadStartProcess -ModuleName HeadStart {
                throw [System.Management.Automation.CommandNotFoundException]::new("The program 'ssh' was not found.")
            }
        }

        It 'stops with a message that says to install the OpenSSH client' {
            { Invoke-Ssh -Parameters @{ ErrorAction = 'SilentlyContinue' } } |
                Should -Throw -ExpectedMessage '*OpenSSH client*'
        }
    }

    Context 'when the ssh program cannot be started' {
        BeforeAll {
            Mock Invoke-HeadStartProcess -ModuleName HeadStart {
                throw "The program 'C:\ssh.exe' could not be started: Access is denied."
            }
        }

        It 'stops the run with the reason' {
            { Invoke-Ssh -Parameters @{ ErrorAction = 'SilentlyContinue' } } |
                Should -Throw -ExpectedMessage '*could not be started: Access is denied.*'
        }
    }

    Context 'with invalid parameters' {
        BeforeAll {
            Mock Invoke-HeadStartProcess -ModuleName HeadStart { ConvertTo-ProcessResult -Result $script:results.Success }
        }

        It 'rejects <Name> = <Value>' -ForEach @(
            @{ Name = 'Address'; Value = '-oProxyCommand=calc' }
            @{ Name = 'Address'; Value = '' }
            @{ Name = 'User'; Value = 'ScanUser' }
            @{ Name = 'User'; Value = '-oProxyCommand=calc' }
            @{ Name = 'Port'; Value = 0 }
            @{ Name = 'Port'; Value = 65536 }
            @{ Name = 'ConnectTimeoutSeconds'; Value = 0 }
            @{ Name = 'ConnectTimeoutSeconds'; Value = 61 }
            @{ Name = 'CommandTimeoutSeconds'; Value = 4 }
            @{ Name = 'CommandTimeoutSeconds'; Value = 601 }
            @{ Name = 'Command'; Value = 'rm -rf /' }
            @{ Name = 'SshConfigPath'; Value = 'ssh_config' }
            @{ Name = 'SshConfigPath'; Value = 'none' }
        ) {
            { Invoke-Ssh -Parameters @{ $Name = $Value } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            Should -Invoke Invoke-HeadStartProcess -ModuleName HeadStart -Times 0 -Exactly
        }
    }
}
