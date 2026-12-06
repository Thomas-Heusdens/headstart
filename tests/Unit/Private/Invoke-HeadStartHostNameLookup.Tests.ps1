# Tests for Invoke-HeadStartHostNameLookup: starts a host name lookup and returns its task.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartHostNameLookup' {
    # An IP address is returned without a DNS query, so these tests need no network.
    It 'returns a task that holds the address <Address> itself' -ForEach @(
        @{ Address = '192.0.2.10' }
        @{ Address = '2001:db8::10' }
    ) {
        $task = InModuleScope HeadStart -Parameters @{ Address = $Address } {
            param($Address)
            Invoke-HeadStartHostNameLookup -Name $Address
        }

        $task | Should -BeOfType ([System.Threading.Tasks.Task[System.Net.IPAddress[]]])
        $task.Wait([timespan]::FromSeconds(5)) | Should -BeTrue
        $task.Result.IPAddressToString | Should -Be $Address
    }

    It 'rejects a name that is not an address or a host name' {
        { InModuleScope HeadStart { Invoke-HeadStartHostNameLookup -Name '-oProxyCommand=calc' } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*'
    }

    It 'rejects an empty name' {
        { InModuleScope HeadStart { Invoke-HeadStartHostNameLookup -Name '' } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*'
    }
}
