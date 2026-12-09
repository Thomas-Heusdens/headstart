# Tests for Wait-HeadStartRateLimit: keeps a minimum gap between two requests to the same source.
# Get-Date and Start-Sleep are mocked: the clock is set by the test and nothing really waits.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Wait-HeadStartRateLimit' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: sets the time the mocked Get-Date returns.
        .PARAMETER Seconds
            Seconds after 2026-12-09 10:00:00 UTC.
        .EXAMPLE
            Set-Clock 1.5
        #>
        function script:Set-Clock {
            param([double]$Seconds)
            $script:clock = [datetime]::new(2026, 12, 9, 10, 0, 0, [System.DateTimeKind]::Utc).AddSeconds($Seconds)
        }

        <#
        .SYNOPSIS
            Test helper: runs Wait-HeadStartRateLimit inside the module.
        .PARAMETER Source
            The name of the data source.
        .PARAMETER Milliseconds
            The minimum gap in milliseconds.
        .EXAMPLE
            Invoke-Wait -Source 'NVD' -Milliseconds 6000
        #>
        function script:Invoke-Wait {
            param([string]$Source = 'NVD', [int]$Milliseconds = 6000)

            InModuleScope HeadStart -Parameters @{ Source = $Source; Milliseconds = $Milliseconds } {
                param($Source, $Milliseconds)
                Wait-HeadStartRateLimit -Source $Source -MinimumIntervalMilliseconds $Milliseconds -Verbose 4>&1
            }
        }
    }

    BeforeEach {
        # Every test starts without earlier requests.
        InModuleScope HeadStart { $script:lastRequestTimes.Clear() }
        Set-Clock 0
        Mock -ModuleName HeadStart Get-Date { $script:clock }
        Mock -ModuleName HeadStart Start-Sleep { }
    }

    It 'does not wait before the first request to a source' {
        $null = Invoke-Wait

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
    }

    It 'waits the rest of the gap when the next request comes too early' {
        $null = Invoke-Wait
        Set-Clock 1.5

        $null = Invoke-Wait

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Milliseconds -eq 4500 }
    }

    It 'does not wait when the gap has already passed' {
        $null = Invoke-Wait
        Set-Clock 6

        $null = Invoke-Wait

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
    }

    It 'counts the gap from the moment the earlier request could go, after its own wait' {
        $null = Invoke-Wait
        Set-Clock 1
        # Waits 5 s, so this request goes at 6 s.
        $null = Invoke-Wait
        Set-Clock 8

        # The next one may go at 12 s: 4 s from now. Counted from the call at 1 s, it would not wait.
        $null = Invoke-Wait

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Milliseconds -eq 5000 }
        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Milliseconds -eq 4000 }
    }

    It 'keeps a separate gap for each source' {
        $null = Invoke-Wait -Source 'NVD'
        Set-Clock 1

        $null = Invoke-Wait -Source 'OSV'

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
    }

    It 'ignores the case of the source name' {
        $null = Invoke-Wait -Source 'NVD'
        Set-Clock 1

        $null = Invoke-Wait -Source 'nvd'

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Milliseconds -eq 5000 }
    }

    It 'never waits with a gap of 0' {
        $null = Invoke-Wait -Milliseconds 0
        $null = Invoke-Wait -Milliseconds 0

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
    }

    It 'never waits longer than the gap when the clock was set back' {
        $null = Invoke-Wait
        Set-Clock -3600

        $null = Invoke-Wait

        Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Milliseconds -eq 6000 }
    }

    It 'says in a verbose message how long it waits and why' {
        $null = Invoke-Wait
        Set-Clock 1.5

        $verbose = Invoke-Wait | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] }

        $verbose.Message | Should -Be 'Waiting 4500 ms before the next request to NVD: at most one request every 6000 ms.'
    }

    It 'returns nothing' {
        $output = Invoke-Wait | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] }

        $output | Should -BeNullOrEmpty
    }

    It 'refuses <Name> <Value>' -ForEach @(
        @{ Name = 'Source'; Value = '' }
        @{ Name = 'MinimumIntervalMilliseconds'; Value = -1 }
        @{ Name = 'MinimumIntervalMilliseconds'; Value = 3600001 }
    ) {
        {
            InModuleScope HeadStart -Parameters @{ Name = $Name; Value = $Value } {
                param($Name, $Value)
                $parameters = @{ Source = 'NVD'; MinimumIntervalMilliseconds = 6000 }
                $parameters[$Name] = $Value
                Wait-HeadStartRateLimit @parameters
            }
        } | Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Name'*"
    }
}
