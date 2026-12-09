# Tests for Get-HeadStartRetryDelay: the number of seconds to wait before the next attempt of an HTTP request.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartRetryDelay' {
    BeforeAll {
        # A fixed "now", a Wednesday, so dates in the tests are exact.
        $script:now = [DateTimeOffset]::new(2026, 12, 9, 10, 0, 0, [TimeSpan]::Zero)

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartRetryDelay inside the module.
        .DESCRIPTION
            Get-HeadStartRetryDelay is a private function, so it can only be called inside the module.
            Defaults: attempt 1, first delay 2 seconds, longest wait 120 seconds, the fixed "now".
            With -WithVerbose, the verbose messages are returned too, as VerboseRecord objects.
        .PARAMETER Parameters
            Parameters that replace or add to the defaults.
        .PARAMETER WithVerbose
            Also return the verbose messages.
        .EXAMPLE
            Invoke-RetryDelay -Parameters @{ RetryAfter = '30' }
            Returns 30.
        #>
        function script:Invoke-RetryDelay {
            param([hashtable]$Parameters = @{}, [switch]$WithVerbose)

            $all = @{ Attempt = 1; BaseDelaySeconds = 2; MaxWaitSeconds = 120; Now = $script:now }
            foreach ($key in $Parameters.Keys) {
                $all[$key] = $Parameters[$key]
            }

            InModuleScope HeadStart -Parameters @{ All = $all; WithVerbose = [bool]$WithVerbose } {
                param($All, $WithVerbose)
                if ($WithVerbose) {
                    Get-HeadStartRetryDelay @All -Verbose 4>&1
                } else {
                    Get-HeadStartRetryDelay @All
                }
            }
        }
    }

    Context 'without a Retry-After value' {
        It 'waits the first delay after attempt <Attempt> times 2 to the power of attempt - 1: <Expected> s' -ForEach @(
            @{ Attempt = 1; Expected = 2 }
            @{ Attempt = 2; Expected = 4 }
            @{ Attempt = 3; Expected = 8 }
        ) {
            Invoke-RetryDelay -Parameters @{ Attempt = $Attempt } | Should -Be $Expected
        }

        It 'starts from the first delay it is given' {
            Invoke-RetryDelay -Parameters @{ Attempt = 2; BaseDelaySeconds = 5 } | Should -Be 10
        }

        It 'treats <Name> as no Retry-After value' -ForEach @(
            @{ Name = 'an empty string'; Value = '' }
            @{ Name = '$null'; Value = $null }
            @{ Name = 'only spaces'; Value = '   ' }
        ) {
            Invoke-RetryDelay -Parameters @{ RetryAfter = $Value } | Should -Be 2
        }

        It 'never waits longer than the longest wait: attempt 10 with a first delay of 60 s waits 120 s' {
            Invoke-RetryDelay -Parameters @{ Attempt = 10; BaseDelaySeconds = 60 } | Should -Be 120
        }

        It 'does not overflow on a very high attempt number' {
            Invoke-RetryDelay -Parameters @{ Attempt = 5000; BaseDelaySeconds = 60 } | Should -Be 120
        }

        It 'returns an int' {
            Invoke-RetryDelay | Should -BeOfType [int]
        }
    }

    Context 'with Retry-After in seconds' {
        It 'waits the number of seconds the server asks for, not the doubling delay' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = '30'; Attempt = 3 } | Should -Be 30
        }

        It 'waits 0 seconds for Retry-After 0' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = '0' } | Should -Be 0
        }

        It 'ignores spaces around the number' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = ' 30 ' } | Should -Be 30
        }

        It 'waits exactly the longest wait when the server asks for it' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = '120' } | Should -Be 120
        }

        It 'returns nothing when the server asks for <RetryAfter> s, longer than the longest wait' -ForEach @(
            @{ RetryAfter = '121' }
            @{ RetryAfter = '3600' }
            @{ RetryAfter = '99999999999999999999999999999999' }
        ) {
            Invoke-RetryDelay -Parameters @{ RetryAfter = $RetryAfter } | Should -BeNullOrEmpty
        }

        It 'says in a verbose message how long the server asked to wait when that is too long' {
            $verbose = Invoke-RetryDelay -Parameters @{ RetryAfter = '3600' } -WithVerbose |
                Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }
            $verbose.Message | Should -Match '3600'
            $verbose.Message | Should -Match '120'
        }

        It 'returns an int' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = '30' } | Should -BeOfType [int]
        }
    }

    Context 'with Retry-After as an HTTP date' {
        It 'waits until the date in <Format> format' -ForEach @(
            @{ Format = 'IMF-fixdate'; RetryAfter = 'Wed, 09 Dec 2026 10:01:00 GMT' }
            @{ Format = 'rfc850-date'; RetryAfter = 'Wednesday, 09-Dec-26 10:01:00 GMT' }
            @{ Format = 'asctime-date'; RetryAfter = 'Wed Dec  9 10:01:00 2026' }
        ) {
            Invoke-RetryDelay -Parameters @{ RetryAfter = $RetryAfter } | Should -Be 60
        }

        It 'rounds a part of a second up, so it never asks again too early' {
            $halfPastTen = $script:now.AddMilliseconds(500)
            Invoke-RetryDelay -Parameters @{ RetryAfter = 'Wed, 09 Dec 2026 10:01:30 GMT'; Now = $halfPastTen } |
                Should -Be 90
        }

        It 'waits 0 seconds for a date in the past' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = 'Wed, 09 Dec 2026 09:59:00 GMT' } | Should -Be 0
        }

        It 'waits exactly the longest wait for a date that far ahead' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = 'Wed, 09 Dec 2026 10:02:00 GMT' } | Should -Be 120
        }

        It 'returns nothing for a date further ahead than the longest wait' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = 'Wed, 09 Dec 2026 11:00:00 GMT' } | Should -BeNullOrEmpty
        }

        It 'reads a two-digit year at most 50 years ahead as the future: 60 is 2060' {
            # .NET's own rule would read 60 as 1960, a date in the past, and wait 0 seconds.
            Invoke-RetryDelay -Parameters @{ RetryAfter = 'Thursday, 01-Jan-60 00:00:00 GMT' } | Should -BeNullOrEmpty
        }

        It 'reads a two-digit year more than 50 years ahead as the past: 99 is 1999' {
            Invoke-RetryDelay -Parameters @{ RetryAfter = 'Friday, 01-Jan-99 00:00:00 GMT' } | Should -Be 0
        }
    }

    Context 'with an invalid Retry-After value' {
        It 'falls back to the doubling delay for <Name>' -ForEach @(
            @{ Name = 'a word'; Value = 'soon' }
            @{ Name = 'a negative number'; Value = '-5' }
            @{ Name = 'a plus sign'; Value = '+30' }
            @{ Name = 'a decimal number'; Value = '1.5' }
            @{ Name = 'a number with a unit'; Value = '30s' }
            @{ Name = 'digits from another script'; Value = [string][char]0x0663 + [char]0x0660 }
            @{ Name = 'a weekday that does not match the date'; Value = 'Thu, 09 Dec 2026 10:01:00 GMT' }
            @{ Name = 'a time zone other than GMT'; Value = 'Wed, 09 Dec 2026 10:01:00 PST' }
            @{ Name = 'a one-digit day in IMF-fixdate'; Value = 'Wed, 9 Dec 2026 10:01:00 GMT' }
        ) {
            Invoke-RetryDelay -Parameters @{ RetryAfter = $Value } | Should -Be 2
        }

        It 'says so in a verbose message without repeating the value' {
            $verbose = Invoke-RetryDelay -Parameters @{ RetryAfter = 'soon<script>' } -WithVerbose |
                Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }
            $verbose.Message | Should -Match 'Retry-After'
            $verbose.Message | Should -Not -Match 'soon'
        }
    }

    Context 'parameter validation' {
        It 'refuses <Name> <Value>' -ForEach @(
            @{ Name = 'Attempt'; Value = 0 }
            @{ Name = 'Attempt'; Value = -1 }
            @{ Name = 'BaseDelaySeconds'; Value = 0 }
            @{ Name = 'MaxWaitSeconds'; Value = 0 }
        ) {
            { Invoke-RetryDelay -Parameters @{ $Name = $Value } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Name'*"
        }
    }
}
