# Tests for Test-HeadStartAddress: checks that a host address is an IP address or a host name.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Test-HeadStartAddress' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Test-HeadStartAddress inside the module.
        .DESCRIPTION
            Test-HeadStartAddress is a private function, so it can only be called inside the module.
        .PARAMETER Address
            The address to check.
        .EXAMPLE
            Invoke-TestAddress -Address 'host01.example.test'
            Returns $true.
        #>
        function script:Invoke-TestAddress {
            param([string]$Address)

            InModuleScope HeadStart -Parameters @{ Value = $Address } {
                param($Value)
                Test-HeadStartAddress -Address $Value
            }
        }
    }

    Context 'with a valid address' {
        It 'returns a boolean' {
            Invoke-TestAddress -Address 'host01.example.test' | Should -BeOfType [bool]
        }

        It 'accepts <Description>: <Address>' -ForEach @(
            @{ Description = 'an IPv4 address'; Address = '192.0.2.10' }
            @{ Description = 'the lowest IPv4 address'; Address = '0.0.0.0' }
            @{ Description = 'the highest IPv4 address'; Address = '255.255.255.255' }
            @{ Description = 'an IPv6 address'; Address = '2001:db8::10' }
            @{ Description = 'the IPv6 loopback address'; Address = '::1' }
            @{ Description = 'an IPv6 address with an IPv4 part'; Address = '::ffff:192.0.2.10' }
            @{ Description = 'a host name of one label'; Address = 'localhost' }
            @{ Description = 'a fully qualified host name'; Address = 'host01.example.test' }
            @{ Description = 'a host name in capitals'; Address = 'HOST01.Example.TEST' }
            @{ Description = 'a host name with a hyphen'; Address = 'web-01.example.test' }
            @{ Description = 'a label that starts with a digit'; Address = '1host.example.test' }
            @{ Description = 'a label of 63 characters'; Address = ('a' * 63) + '.example.test' }
            @{ Description = 'a name of 255 characters'; Address = (@('a' * 63) * 4) -join '.' }
        ) {
            Invoke-TestAddress -Address $Address | Should -BeTrue
        }
    }

    Context 'with an invalid address' {
        It 'rejects <Description>: <Address>' -ForEach @(
            @{ Description = 'an empty string'; Address = '' }
            @{ Description = 'an ssh option'; Address = '-oProxyCommand=calc' }
            @{ Description = 'a name followed by an ssh option'; Address = 'host01.example.test -oProxyCommand=calc' }
            @{ Description = 'a user in the address'; Address = 'scanuser@host01.example.test' }
            @{ Description = 'a port in the address'; Address = 'host01.example.test:22' }
            @{ Description = 'an IPv4 number above 255'; Address = '256.0.0.1' }
            @{ Description = 'an IPv4 address with three parts'; Address = '192.0.2' }
            @{ Description = 'an IPv4 address with five parts'; Address = '192.0.2.10.5' }
            @{ Description = 'an IPv4 number with a leading zero (octal)'; Address = '010.0.0.1' }
            @{ Description = 'an IPv6 address in brackets'; Address = '[2001:db8::10]' }
            @{ Description = 'an IPv6 address with a zone'; Address = 'fe80::1%eth0' }
            @{ Description = 'an IPv6 address with two ::'; Address = '2001:db8::10::1' }
            @{ Description = 'a label that starts with a hyphen'; Address = '-host01.example.test' }
            @{ Description = 'a label that ends with a hyphen'; Address = 'host01-.example.test' }
            @{ Description = 'an underscore'; Address = 'host_01.example.test' }
            @{ Description = 'an empty label'; Address = 'host01..example.test' }
            @{ Description = 'a trailing dot'; Address = 'host01.example.test.' }
            @{ Description = 'a space'; Address = 'host 01.example.test' }
            @{ Description = 'a semicolon'; Address = 'host01.example.test;id' }
            @{ Description = 'a top-level label of only digits'; Address = 'host01.example.123' }
            @{ Description = 'a label of 64 characters'; Address = ('a' * 64) + '.example.test' }
            @{ Description = 'a name of 257 characters'; Address = ((@('a' * 63) * 4) -join '.') + '.b' }
            @{ Description = 'a trailing newline'; Address = "host01.example.test`n" }
            @{ Description = 'a newline after an IPv4 address'; Address = "192.0.2.10`n" }
            @{ Description = 'a letter outside ASCII'; Address = "h$([char]0x00F4)st01.example.test" }
        ) {
            Invoke-TestAddress -Address $Address | Should -BeFalse
        }
    }
}
