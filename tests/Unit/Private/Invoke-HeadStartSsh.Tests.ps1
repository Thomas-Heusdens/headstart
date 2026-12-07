# Tests for Invoke-HeadStartSsh: runs one fixed command on a host over ssh and classifies failures.
# ssh is mocked: the mock replays real ssh results saved in tests/Fixtures/ssh/SshResults.psd1.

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
                Address        = 'host01.example.test'
                Port           = 2222
                User           = 'scanuser'
                Command        = 'OsRelease'
                TimeoutSeconds = 5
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
            Returns the error record of the current ssh mock.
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
            Test helper: replays a saved ssh result the way a real ssh process would deliver it.
        .DESCRIPTION
            Called from the ssh mock. Writes the output lines as strings and the error lines as
            the error records PowerShell makes from a program's standard error, then sets the
            exit code in $LASTEXITCODE.
        .PARAMETER Result
            One entry of SshResults.psd1: ExitCode, Output and Error.
        .EXAMPLE
            Write-SshResult -Result $script:results.Success
            Writes the os-release lines and sets $LASTEXITCODE to 0.
        #>
        function script:Write-SshResult {
            param([hashtable]$Result)

            foreach ($line in $Result.Output) {
                $line
            }
            foreach ($line in $Result.Error) {
                $exception = [System.Management.Automation.RemoteException]::new($line)
                [System.Management.Automation.ErrorRecord]::new($exception, 'NativeCommandError', 'NotSpecified', $null)
            }
            Set-Variable -Name LASTEXITCODE -Value $Result.ExitCode -Scope Global
        }

        $fixturePath = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/ssh/SshResults.psd1'
        $script:results = Import-PowerShellDataFile -LiteralPath $fixturePath
    }

    Context 'when the command succeeds' {
        BeforeAll {
            Mock ssh -ModuleName HeadStart {
                $script:sshArguments = $args
                Write-SshResult -Result $script:results.Success
            }
        }

        It 'returns the output lines of the command' {
            $result = @(Invoke-Ssh)

            $result.Count | Should -Be 9
            $result | ForEach-Object { $_ | Should -BeOfType ([string]) }
            $result[5] | Should -BeExactly 'ID=debian'
        }

        It 'calls ssh once with the fixed options, the host and the fixed command' {
            Invoke-Ssh -Parameters @{ TimeoutSeconds = 7 } | Out-Null

            Should -Invoke ssh -ModuleName HeadStart -Times 1 -Exactly
            $script:sshArguments | Should -Be @(
                '-o', 'BatchMode=yes'
                '-o', 'ConnectTimeout=7'
                '-p', '2222'
                '-l', 'scanuser'
                '--', 'host01.example.test'
                'cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release'
            )
        }

        It 'passes an IPv6 address after --' {
            Invoke-Ssh -Parameters @{ Address = '2001:db8::10' } | Out-Null

            $script:sshArguments[8..9] | Should -Be @('--', '2001:db8::10')
        }

        It 'writes no error' {
            Get-SshError | Should -Be 'no error'
        }
    }

    Context 'when the command succeeds with a warning on standard error' {
        BeforeAll {
            Mock ssh -ModuleName HeadStart {
                $result = $script:results.Success.Clone()
                $result.Error = @('** WARNING: connection is not using a post-quantum key exchange algorithm.')
                Write-SshResult -Result $result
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
            Mock ssh -ModuleName HeadStart { Write-SshResult -Result $script:currentResult }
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

    Context 'when ssh fails in another way' {
        It 'writes HeadStartSshFailed with the ssh message' {
            $script:currentResult = @{ ExitCode = 255; Output = @(); Error = @('Received disconnect from 192.0.2.10 port 22:2: Too many authentication failures') }
            Mock ssh -ModuleName HeadStart { Write-SshResult -Result $script:currentResult }

            $caught = Get-SshError

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartSshFailed,*'
            $caught.Exception.Message | Should -BeLike "ssh to 'host01.example.test' on port 2222 failed.*Too many authentication failures"
        }

        It 'says that ssh gave no reason when standard error is empty' {
            $script:currentResult = @{ ExitCode = 255; Output = @(); Error = @() }
            Mock ssh -ModuleName HeadStart { Write-SshResult -Result $script:currentResult }

            (Get-SshError).Exception.Message | Should -BeLike '*ssh gave no reason*'
        }

        It 'removes control characters from the ssh message and cuts it at 200 characters' {
            $long = "`e[31mred`e[0m " + ('x' * 300)
            $script:currentResult = @{ ExitCode = 255; Output = @(); Error = @($long) }
            Mock ssh -ModuleName HeadStart { Write-SshResult -Result $script:currentResult }

            $message = (Get-SshError).Exception.Message

            $message | Should -Not -Match '\p{Cc}'
            $message | Should -BeLike "*$('x' * 150)...*"
            $message | Should -Not -BeLike "*$('x' * 201)*"
        }
    }

    Context 'when ssh is not installed' {
        BeforeAll {
            Mock ssh -ModuleName HeadStart {
                throw [System.Management.Automation.CommandNotFoundException]::new("The term 'ssh' is not recognized.")
            }
        }

        It 'stops with a message that says to install the OpenSSH client' {
            { Invoke-Ssh -Parameters @{ ErrorAction = 'SilentlyContinue' } } |
                Should -Throw -ExpectedMessage '*OpenSSH client*'
        }
    }

    Context 'with invalid parameters' {
        BeforeAll {
            Mock ssh -ModuleName HeadStart { Write-SshResult -Result $script:results.Success }
        }

        It 'rejects <Name> = <Value>' -ForEach @(
            @{ Name = 'Address'; Value = '-oProxyCommand=calc' }
            @{ Name = 'Address'; Value = '' }
            @{ Name = 'User'; Value = 'ScanUser' }
            @{ Name = 'User'; Value = '-oProxyCommand=calc' }
            @{ Name = 'Port'; Value = 0 }
            @{ Name = 'Port'; Value = 65536 }
            @{ Name = 'TimeoutSeconds'; Value = 0 }
            @{ Name = 'TimeoutSeconds'; Value = 61 }
            @{ Name = 'Command'; Value = 'rm -rf /' }
        ) {
            { Invoke-Ssh -Parameters @{ $Name = $Value } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            Should -Invoke ssh -ModuleName HeadStart -Times 0 -Exactly
        }
    }
}
