# Tests for Invoke-HeadStartProcess: runs a program with a time limit and returns its output.
# The program started in these tests is pwsh itself, so they need no network and no ssh.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    # The pwsh program that runs these tests.
    $script:pwshPath = (Get-Process -Id $PID).Path

    <#
    .SYNOPSIS
        Runs a short PowerShell script as a separate program through Invoke-HeadStartProcess.
    .PARAMETER Script
        The PowerShell code the child pwsh runs.
    .PARAMETER TimeoutSeconds
        The time limit passed to Invoke-HeadStartProcess.
    .EXAMPLE
        Invoke-ChildScript -Script 'exit 3'
    #>
    function Invoke-ChildScript {
        param (
            [string]$Script,
            [int]$TimeoutSeconds = 30
        )
        $parameters = @{
            FilePath       = $script:pwshPath
            ArgumentList   = @('-NoProfile', '-NonInteractive', '-Command', $Script)
            TimeoutSeconds = $TimeoutSeconds
        }
        InModuleScope HeadStart -Parameters @{ Splat = $parameters } {
            param($Splat)
            Invoke-HeadStartProcess @Splat
        }
    }
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartProcess' {
    Context 'a program that finishes in time' {
        It 'returns a hashtable with the output lines, exit code 0 and no time-out' {
            $result = Invoke-ChildScript -Script '[Console]::Out.Write("first`nsecond`n")'

            $result | Should -BeOfType ([hashtable])
            $result.Output | Should -Be @('first', 'second')
            $result.Error.Count | Should -Be 0
            $result.ExitCode | Should -Be 0
            $result.TimedOut | Should -BeFalse
        }

        It 'keeps empty lines between other lines and drops only the final line break' {
            $result = Invoke-ChildScript -Script '[Console]::Out.Write("a`n`nb`n")'

            $result.Output | Should -Be @('a', '', 'b')
        }

        It 'splits lines that end with a carriage return and a line feed' {
            $result = Invoke-ChildScript -Script '[Console]::Out.Write("a`r`nb`r`n")'

            $result.Output | Should -Be @('a', 'b')
        }

        It 'returns the standard error lines apart from the output' {
            $result = Invoke-ChildScript -Script '[Console]::Error.Write("warning one`n"); [Console]::Out.Write("data`n")'

            $result.Output | Should -Be @('data')
            $result.Error | Should -Be @('warning one')
        }

        It 'returns empty string arrays when the program writes nothing' {
            $result = Invoke-ChildScript -Script 'exit 0'

            $result.Output -is [string[]] | Should -BeTrue
            $result.Output.Count | Should -Be 0
            $result.Error -is [string[]] | Should -BeTrue
            $result.Error.Count | Should -Be 0
        }

        It 'returns the exit code of a program that fails' {
            $result = Invoke-ChildScript -Script '[Console]::Error.Write("broken`n"); exit 3'

            $result.ExitCode | Should -Be 3
            $result.Error | Should -Be @('broken')
            $result.TimedOut | Should -BeFalse
        }

        It 'reads the output as UTF-8' {
            $script = '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); [Console]::Out.Write("caf$([char]0xE9)`n")'

            $result = Invoke-ChildScript -Script $script

            $result.Output | Should -Be @("caf$([char]0xE9)")
        }

        It 'gives the program an empty standard input, so it never waits for typing' {
            $result = Invoke-ChildScript -Script '$text = [Console]::In.ReadToEnd(); [Console]::Out.Write("read $($text.Length)`n")' -TimeoutSeconds 30

            $result.TimedOut | Should -BeFalse
            $result.Output | Should -Be @('read 0')
        }

        It 'passes each argument unchanged, also with spaces and quotes' {
            $scriptPath = Join-Path -Path $TestDrive -ChildPath 'Show-Arguments.ps1'
            Set-Content -Path $scriptPath -Value 'foreach ($argument in $args) { [Console]::Out.Write("<$argument>`n") }'
            $arguments = @('-NoProfile', '-NonInteractive', '-File', $scriptPath, 'with space', 'double"quote', "single'quote", 'semi;colon')

            $result = InModuleScope HeadStart -Parameters @{ Path = $script:pwshPath; Arguments = $arguments } {
                param($Path, $Arguments)
                Invoke-HeadStartProcess -FilePath $Path -ArgumentList $Arguments -TimeoutSeconds 30
            }

            $result.Output | Should -Be @('<with space>', '<double"quote>', "<single'quote>", '<semi;colon>')
        }
    }

    Context 'a program that runs longer than the time limit' {
        It 'stops it and returns TimedOut without output or exit code' {
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

            $result = Invoke-ChildScript -Script '[Console]::Out.Write("started`n"); Start-Sleep -Seconds 60' -TimeoutSeconds 2

            $stopwatch.Elapsed.TotalSeconds | Should -BeLessThan 20
            $result.TimedOut | Should -BeTrue
            $result.ExitCode | Should -BeNullOrEmpty
            $result.Output.Count | Should -Be 0
            $result.Error.Count | Should -Be 0
        }

        It 'also stops the processes the program started itself' {
            $pidFile = Join-Path -Path $TestDrive -ChildPath 'pids.txt'
            $script = @"
`$child = Start-Process -FilePath '$($script:pwshPath)' -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 60' -NoNewWindow -PassThru
Set-Content -Path '$pidFile' -Value `$PID, `$child.Id
Start-Sleep -Seconds 60
"@

            $result = Invoke-ChildScript -Script $script -TimeoutSeconds 6

            $result.TimedOut | Should -BeTrue
            $processIds = @(Get-Content -Path $pidFile)
            $processIds.Count | Should -Be 2
            # Kill works asynchronously for the child processes: give them a moment to end.
            $deadline = [datetime]::UtcNow.AddSeconds(5)
            do {
                $running = @($processIds | ForEach-Object { Get-Process -Id $_ -ErrorAction Ignore })
                if ($running.Count -gt 0) { Start-Sleep -Milliseconds 200 }
            } while ($running.Count -gt 0 -and [datetime]::UtcNow -lt $deadline)
            $running.Count | Should -Be 0
        }
    }

    Context 'a program that cannot run' {
        It 'throws CommandNotFoundException with a clear message when the program does not exist' {
            { InModuleScope HeadStart { Invoke-HeadStartProcess -FilePath 'headstart-no-such-program' -TimeoutSeconds 5 } } |
                Should -Throw -ExceptionType ([System.Management.Automation.CommandNotFoundException]) -ExpectedMessage "The program 'headstart-no-such-program' was not found*"
        }

        It 'throws a clear message when the file cannot be started as a program' -Skip:(-not $IsWindows) {
            # On Windows any file counts as an application for Get-Command, but a text file cannot start.
            $textFile = Join-Path -Path $TestDrive -ChildPath 'not-a-program.txt'
            Set-Content -Path $textFile -Value 'just text'

            { InModuleScope HeadStart -Parameters @{ Path = $textFile } {
                    param($Path)
                    Invoke-HeadStartProcess -FilePath $Path -TimeoutSeconds 5
                } } | Should -Throw -ExpectedMessage "The program '*not-a-program.txt' could not be started*"
        }
    }

    Context 'parameter validation' {
        It 'rejects an empty program name' {
            { InModuleScope HeadStart { Invoke-HeadStartProcess -FilePath '' -TimeoutSeconds 5 } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a time limit of <Seconds> seconds' -ForEach @(
            @{ Seconds = 0 }
            @{ Seconds = 601 }
        ) {
            { InModuleScope HeadStart -Parameters @{ Seconds = $Seconds } {
                    param($Seconds)
                    Invoke-HeadStartProcess -FilePath 'pwsh' -TimeoutSeconds $Seconds
                } } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a missing argument list' {
            { InModuleScope HeadStart { Invoke-HeadStartProcess -FilePath 'pwsh' -ArgumentList $null -TimeoutSeconds 5 } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
