# Tests for Receive-HeadStartOutput: logs the warnings and errors of a step and passes everything on.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Receive-HeadStartOutput' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: sends the output of a script block through Receive-HeadStartOutput.
        .DESCRIPTION
            Returns the output, warnings and errors that came out, and the text of the log file.
        .PARAMETER Step
            The script block that plays the part of a step.
        .PARAMETER MinimumLevel
            The lowest level that is written to the log.
        .EXAMPLE
            Invoke-Receive -Step { Write-Warning 'Careful.' }
            Returns the warning in Warnings and the log line in Log.
        #>
        function script:Invoke-Receive {
            param([scriptblock]$Step, [string]$MinimumLevel = 'Info')

            $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
            $records = InModuleScope HeadStart -Parameters @{ Step = $Step; Folder = $folder; MinimumLevel = $MinimumLevel } {
                param($Step, $Folder, $MinimumLevel)
                $log = @{ LogPath = $Folder; RunStart = [DateTimeOffset]::new(2026, 12, 21, 10, 15, 30, [timespan]::Zero); MinimumLevel = $MinimumLevel }
                & $Step 2>&1 3>&1 | Receive-HeadStartOutput @log 2>&1 3>&1
            }
            $file = Join-Path -Path $folder -ChildPath 'HeadStart-20261221-101530.log'
            @{
                Output   = @($records | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] -and $_ -isnot [System.Management.Automation.ErrorRecord] })
                Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                Log      = @(if (Test-Path -LiteralPath $file) { Get-Content -LiteralPath $file })
            }
        }
    }

    It 'passes on the output of the step, without logging it' {
        $result = Invoke-Receive -Step { @{ Findings = 1 }; 'text' }

        $result.Output.Count | Should -Be 2
        $result.Output[0].Findings | Should -Be 1
        $result.Output[1] | Should -BeExactly 'text'
        $result.Log | Should -HaveCount 0
    }

    It 'logs a warning and still shows it' {
        $result = Invoke-Receive -Step { Write-Warning -Message 'The NVD could not be asked.'; 'result' }

        $result.Warnings | Should -HaveCount 1
        $result.Warnings[0].Message | Should -BeExactly 'The NVD could not be asked.'
        $result.Output | Should -Be 'result'
        $result.Log | Should -HaveCount 1
        $result.Log[0] | Should -BeLike '* `[WARNING`] The NVD could not be asked.'
    }

    It 'logs an error and passes on the same error' {
        $result = Invoke-Receive -Step { Write-Error -Message 'The cache file could not be written.' -ErrorId 'HeadStartCacheWriteFailed'; 'result' }

        $result.Errors | Should -HaveCount 1
        $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCacheWriteFailed*'
        $result.Output | Should -Be 'result'
        $result.Log | Should -HaveCount 1
        $result.Log[0] | Should -BeLike '* `[ERROR`] The cache file could not be written.'
    }

    It 'shows a warning that is less important than the log level, without logging it' {
        $result = Invoke-Receive -Step { Write-Warning -Message 'Careful.' } -MinimumLevel 'Error'

        $result.Warnings | Should -HaveCount 1
        $result.Log | Should -HaveCount 0
    }

    It 'does not hide an error that stops the step' {
        { Invoke-Receive -Step { throw 'The ssh program was not found.' } } | Should -Throw -ExpectedMessage 'The ssh program was not found.'
    }
}
