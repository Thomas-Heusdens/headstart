# Tests for Resolve-HeadStartHostName: looks up the IP addresses of a host with a time limit.
# The lookup itself (Invoke-HeadStartHostNameLookup) is mocked: each mock returns a task made by
# hand with a TaskCompletionSource, so no test needs a DNS server.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Resolve-HeadStartHostName' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Resolve-HeadStartHostName inside the module.
        .DESCRIPTION
            Resolve-HeadStartHostName is a private function, so it can only be called inside the module.
        .PARAMETER Parameters
            The parameters for Resolve-HeadStartHostName, as a hashtable for splatting.
        .EXAMPLE
            Invoke-Resolve -Parameters @{ Name = 'host01.example.test'; TimeoutSeconds = 5 }
            Returns the addresses of host01.example.test.
        #>
        function script:Invoke-Resolve {
            param([hashtable]$Parameters)

            InModuleScope HeadStart -Parameters @{ Splat = $Parameters } {
                param($Splat)
                Resolve-HeadStartHostName @Splat
            }
        }

        $script:hostName = 'host01.example.test'
    }

    Context 'when the name resolves' {
        BeforeAll {
            Mock Invoke-HeadStartHostNameLookup -ModuleName HeadStart {
                $source = [System.Threading.Tasks.TaskCompletionSource[System.Net.IPAddress[]]]::new()
                $source.SetResult([System.Net.IPAddress[]]@('192.0.2.10', '2001:db8::10'))
                $source.Task
            }
        }

        It 'returns every address as an IPAddress' {
            $result = @(Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 5 })

            $result.Count | Should -Be 2
            $result | ForEach-Object { $_ | Should -BeOfType ([System.Net.IPAddress]) }
            $result.IPAddressToString | Should -Be @('192.0.2.10', '2001:db8::10')
        }

        It 'looks up the name it was given' {
            Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 5 } | Out-Null

            Should -Invoke Invoke-HeadStartHostNameLookup -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Name -eq 'host01.example.test'
            }
        }
    }

    Context 'when the lookup fails' {
        BeforeAll {
            # 11001 is the Windows Sockets code for "host not found".
            $script:cause = [System.Net.Sockets.SocketException]::new(11001).Message.TrimEnd('.')

            Mock Invoke-HeadStartHostNameLookup -ModuleName HeadStart {
                $source = [System.Threading.Tasks.TaskCompletionSource[System.Net.IPAddress[]]]::new()
                $source.SetException([System.Net.Sockets.SocketException]::new(11001))
                $source.Task
            }
        }

        It 'writes error HeadStartNameNotResolved' {
            { Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 5; ErrorAction = 'Stop' } } |
                Should -Throw -ErrorId 'HeadStartNameNotResolved*'
        }

        It 'names the host, the cause and what to check' {
            $message = try {
                Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 5; ErrorAction = 'Stop' }
                'no error'
            } catch {
                $_.Exception.Message
            }

            $message | Should -BeLike "Host name 'host01.example.test' could not be resolved: $script:cause.*"
            $message | Should -BeLike '*Check the spelling in the host list and the DNS settings of this computer.'
        }

        It 'does not stop the caller and returns nothing' {
            $result = Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 5; ErrorAction = 'SilentlyContinue' }

            $result | Should -BeNullOrEmpty
        }
    }

    Context 'when the name resolves to no addresses' {
        BeforeAll {
            Mock Invoke-HeadStartHostNameLookup -ModuleName HeadStart {
                $source = [System.Threading.Tasks.TaskCompletionSource[System.Net.IPAddress[]]]::new()
                $source.SetResult([System.Net.IPAddress[]]@())
                $source.Task
            }
        }

        It 'writes error HeadStartNameNotResolved with the reason' {
            $message = try {
                Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 5; ErrorAction = 'Stop' }
                'no error'
            } catch {
                $_.FullyQualifiedErrorId
                $_.Exception.Message
            }

            $message[0] | Should -BeLike 'HeadStartNameNotResolved*'
            $message[1] | Should -BeLike "Host name 'host01.example.test' resolved to no IP addresses.*"
        }
    }

    Context 'when the lookup does not finish in time' {
        BeforeAll {
            # A task whose result is never set: it never finishes.
            Mock Invoke-HeadStartHostNameLookup -ModuleName HeadStart {
                [System.Threading.Tasks.TaskCompletionSource[System.Net.IPAddress[]]]::new().Task
            }
        }

        It 'writes error HeadStartNameLookupTimedOut after the time limit, with what to do' {
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            $caught = try {
                Invoke-Resolve -Parameters @{ Name = $script:hostName; TimeoutSeconds = 1; ErrorAction = 'Stop' }
                'no error'
            } catch {
                $_
            }
            $timer.Stop()

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartNameLookupTimedOut*'
            $caught.Exception.Message | Should -Be "Host name 'host01.example.test' was not resolved within 1 second(s). Check the DNS server of this computer, or raise ConnectTimeoutSeconds in the configuration."
            $timer.Elapsed.TotalSeconds | Should -BeGreaterOrEqual 0.9
            $timer.Elapsed.TotalSeconds | Should -BeLessThan 5
        }
    }

    Context 'with invalid parameters' {
        It 'rejects a name that is not an address or a host name' {
            { Invoke-Resolve -Parameters @{ Name = '-oProxyCommand=calc'; TimeoutSeconds = 5 } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an empty name' {
            { Invoke-Resolve -Parameters @{ Name = ''; TimeoutSeconds = 5 } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects time limit <Seconds>, outside 1 to 60' -ForEach @(
            @{ Seconds = 0 }
            @{ Seconds = 61 }
        ) {
            { Invoke-Resolve -Parameters @{ Name = 'host01.example.test'; TimeoutSeconds = $Seconds } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
