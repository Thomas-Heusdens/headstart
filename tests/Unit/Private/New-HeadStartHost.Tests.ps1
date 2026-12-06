# Tests for New-HeadStartHost: the factory for HeadStart.Host objects.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'New-HeadStartHost' {
    Context 'with valid input' {
        It 'returns an object with PSTypeName HeadStart.Host' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
            }

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.Host'
        }

        It 'has exactly the fields of the HeadStart.Host contract, in order' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
            }

            $result.PSObject.Properties.Name -join ',' |
                Should -Be 'Address,Port,User,Status,Reason,Os,OsVersion,Ecosystem'
        }

        It 'sets Address, Port and User from the parameters' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address '192.0.2.10' -Port 2222 -User 'scanuser'
            }

            $result.Address | Should -Be '192.0.2.10'
            $result.Port | Should -Be 2222
            $result.Port | Should -BeOfType [int]
            $result.User | Should -Be 'scanuser'
        }

        It 'starts with status NotChecked and no reason' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
            }

            $result.Status | Should -Be 'NotChecked'
            $result.Reason | Should -BeNullOrEmpty
        }

        It 'leaves Reason, Os, OsVersion and Ecosystem $null when they are not given' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
            }

            $result.Reason | Should -BeExactly $null
            $result.Os | Should -BeExactly $null
            $result.OsVersion | Should -BeExactly $null
            $result.Ecosystem | Should -BeExactly $null
        }

        It 'sets Os, OsVersion and Ecosystem when they are given' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' `
                    -Os 'ubuntu' -OsVersion '22.04' -Ecosystem 'Ubuntu:22.04:LTS'
            }

            $result.Status | Should -Be 'Ready'
            $result.Os | Should -Be 'ubuntu'
            $result.OsVersion | Should -Be '22.04'
            $result.Ecosystem | Should -Be 'Ubuntu:22.04:LTS'
        }

        It 'accepts an IPv6 address' {
            $result = InModuleScope HeadStart {
                New-HeadStartHost -Address '2001:db8::10' -Port 22 -User 'scanuser'
            }

            $result.Address | Should -Be '2001:db8::10'
        }

        It 'accepts user name <_>' -ForEach @('_scan', 'scan-user_01', ('a' * 32)) {
            $result = InModuleScope HeadStart -Parameters @{ User = $_ } {
                param($User)
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User $User
            }

            $result.User | Should -Be $_
        }

        It 'accepts failure status <_> with a reason' -ForEach @(
            'NameNotResolved', 'PortUnreachable', 'LoginFailed', 'NotSupported', 'CollectFailed'
        ) {
            $result = InModuleScope HeadStart -Parameters @{ Status = $_ } {
                param($Status)
                New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status $Status -Reason 'Test reason.'
            }

            $result.Status | Should -Be $_
            $result.Reason | Should -Be 'Test reason.'
        }
    }

    Context 'with invalid input' {
        It 'throws when failure status <_> has no reason' -ForEach @(
            'NameNotResolved', 'PortUnreachable', 'LoginFailed', 'NotSupported', 'CollectFailed'
        ) {
            {
                InModuleScope HeadStart -Parameters @{ Status = $_ } {
                    param($Status)
                    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status $Status
                }
            } | Should -Throw -ExpectedMessage '*needs a reason*'
        }

        It 'throws when status <_> has a reason' -ForEach @('NotChecked', 'Ready') {
            {
                InModuleScope HeadStart -Parameters @{ Status = $_ } {
                    param($Status)
                    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status $Status -Reason 'Not allowed.'
                }
            } | Should -Throw -ExpectedMessage '*cannot have a reason*'
        }

        It 'rejects an unknown status' {
            {
                InModuleScope HeadStart {
                    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Safe'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects port <_>' -ForEach @(0, 65536) {
            {
                InModuleScope HeadStart -Parameters @{ Port = $_ } {
                    param($Port)
                    New-HeadStartHost -Address 'host01.example.test' -Port $Port -User 'scanuser'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects address <_> with a message that says what is allowed' -ForEach @(
            '-oProxyCommand=calc', 'scanuser@host01.example.test', '256.0.0.1', 'host01.example.test;id'
        ) {
            {
                InModuleScope HeadStart -Parameters @{ Address = $_ } {
                    param($Address)
                    New-HeadStartHost -Address $Address -Port 22 -User 'scanuser'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage '*not a valid IPv4 address, IPv6 address or host name*'
        }

        It 'rejects user name <_> with a message that says what is allowed' -ForEach @(
            '-oProxyCommand=calc', 'ScanUser', 'scan user', 'scanuser;id', '1scan', ('a' * 33), "scanuser`n"
        ) {
            {
                InModuleScope HeadStart -Parameters @{ User = $_ } {
                    param($User)
                    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User $User
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage '*not a valid user name*'
        }

        It 'rejects an empty <_>' -ForEach @('Address', 'User', 'Reason', 'Os', 'OsVersion', 'Ecosystem') {
            $parameters = @{ Address = 'host01.example.test'; Port = 22; User = 'scanuser'; Status = 'LoginFailed'; Reason = 'Test reason.' }
            $parameters[$_] = ''
            {
                InModuleScope HeadStart -Parameters @{ Splat = $parameters } {
                    param($Splat)
                    New-HeadStartHost @Splat
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
