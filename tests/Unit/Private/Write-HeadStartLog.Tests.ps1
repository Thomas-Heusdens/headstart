# Tests for Write-HeadStartLog: writes one line per message to the log file of a run.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Write-HeadStartLog' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Write-HeadStartLog inside the module.
        .DESCRIPTION
            Write-HeadStartLog is a private function, so it can only be called inside the module.
            Output and the verbose stream are passed back to the test.
        .PARAMETER Parameters
            The parameters for Write-HeadStartLog, as a hashtable for splatting.
        .EXAMPLE
            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Run started.' }
            Writes one Info line with the default test settings.
        #>
        function script:Invoke-WriteLog {
            param([hashtable]$Parameters)

            $splat = @{
                LogPath      = $script:logPath
                RunStart     = $script:runStart
                MinimumLevel = 'Info'
            }
            foreach ($key in $Parameters.Keys) {
                $splat[$key] = $Parameters[$key]
            }

            InModuleScope HeadStart -Parameters @{ Splat = $splat } {
                param($Splat)
                Write-HeadStartLog @Splat
            }
        }

        $script:runStart = [DateTimeOffset]::new(2026, 12, 6, 10, 15, 30, [TimeSpan]::FromHours(1))
        $script:fileName = 'HeadStart-20261206-101530.log'
        # One line: ISO 8601 time with milliseconds and offset, the level, the message.
        $script:linePattern = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{2}:\d{2} \[[A-Z]+\] .+$'
    }

    BeforeEach {
        # Every test gets its own empty log folder.
        $script:logPath = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
        $script:logFile = Join-Path -Path $script:logPath -ChildPath $script:fileName
    }

    Context 'writing a line' {
        It 'creates the log folder and a file named after the run start' {
            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Run started.' }

            $script:logFile | Should -Exist
        }

        It 'writes the time, the level and the message on one line' {
            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Run started.' }

            $lines = @(Get-Content -LiteralPath $script:logFile)
            $lines.Count | Should -Be 1
            $lines[0] | Should -Match $script:linePattern
            $lines[0] | Should -BeLike '* `[INFO`] Run started.'
        }

        It 'adds each message as a new line to the same file' {
            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'First.' }
            Invoke-WriteLog -Parameters @{ Level = 'Warning'; Message = 'Second.' }

            $lines = @(Get-Content -LiteralPath $script:logFile)
            $lines.Count | Should -Be 2
            $lines[1] | Should -BeLike '* `[WARNING`] Second.'
        }

        It 'writes another run to another file' {
            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'First run.' }
            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Second run.'; RunStart = $script:runStart.AddMinutes(1) }

            @(Get-ChildItem -LiteralPath $script:logPath -File).Count | Should -Be 2
        }

        It 'writes the level in capitals, whatever its case' {
            Invoke-WriteLog -Parameters @{ Level = 'error'; Message = 'Failed.' }

            Get-Content -LiteralPath $script:logFile | Should -BeLike '* `[ERROR`] Failed.'
        }

        It 'resolves a relative log path from the current location' {
            Push-Location -LiteralPath $TestDrive
            try {
                Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Relative.'; LogPath = 'relative-logs' }
            } finally {
                Pop-Location
            }

            Join-Path -Path $TestDrive -ChildPath "relative-logs/$script:fileName" | Should -Exist
        }

        It 'writes UTF-8 without a byte order mark' {
            # 'Cafe.' with an accented e (U+00E9), written as a character code so this file stays plain ASCII.
            $message = "Caf$([char]0x00E9)."

            Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = $message }

            $bytes = [System.IO.File]::ReadAllBytes($script:logFile)
            $bytes[0] | Should -Not -Be 0xEF
            Get-Content -LiteralPath $script:logFile -Encoding utf8 | Should -BeLike "*$message"
        }

        It 'keeps a message with line breaks on one line, so it cannot add a fake entry' {
            $message = "ssh failed:`nPermission denied.`r`n2026-12-06T10:00:00.000+01:00 [INFO] Fake entry."

            Invoke-WriteLog -Parameters @{ Level = 'Error'; Message = $message }

            $lines = @(Get-Content -LiteralPath $script:logFile)
            $lines.Count | Should -Be 1
            $lines[0] | Should -BeLike '*ssh failed: | Permission denied. | 2026-12-06*'
        }
    }

    Context 'the minimum level' {
        It 'writes <Level> when the minimum level is <MinimumLevel>' -ForEach @(
            @{ Level = 'Error'; MinimumLevel = 'Error' }
            @{ Level = 'Error'; MinimumLevel = 'Verbose' }
            @{ Level = 'Warning'; MinimumLevel = 'Info' }
            @{ Level = 'Info'; MinimumLevel = 'Info' }
            @{ Level = 'Verbose'; MinimumLevel = 'Verbose' }
        ) {
            Invoke-WriteLog -Parameters @{ Level = $Level; Message = 'Message.'; MinimumLevel = $MinimumLevel }

            $script:logFile | Should -Exist
        }

        It 'skips <Level> when the minimum level is <MinimumLevel>' -ForEach @(
            @{ Level = 'Warning'; MinimumLevel = 'Error' }
            @{ Level = 'Info'; MinimumLevel = 'Warning' }
            @{ Level = 'Verbose'; MinimumLevel = 'Info' }
        ) {
            Invoke-WriteLog -Parameters @{ Level = $Level; Message = 'Message.'; MinimumLevel = $MinimumLevel }

            $script:logFile | Should -Not -Exist
        }
    }

    Context 'the verbose stream' {
        It 'sends every line to the verbose stream' {
            $records = Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Run started.'; Verbose = $true } 4>&1

            @($records).Count | Should -Be 1
            $records.Message | Should -Match $script:linePattern
        }

        It 'sends a line below the minimum level to the verbose stream too' {
            $records = Invoke-WriteLog -Parameters @{ Level = 'Verbose'; Message = 'Detail.'; Verbose = $true } 4>&1

            $records.Message | Should -BeLike '* `[VERBOSE`] Detail.'
            $script:logFile | Should -Not -Exist
        }
    }

    Context 'when the log cannot be written' {
        It 'writes an error that names the file and says what to check' {
            Mock -ModuleName HeadStart Add-Content { throw 'Access to the path is denied.' }

            { Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Run started.'; ErrorAction = 'Stop' } } |
                Should -Throw -ExpectedMessage "*could not write to log file '*$script:fileName'*Access to the path is denied.*"
        }

        It 'does not stop the caller unless asked to' {
            Mock -ModuleName HeadStart Add-Content { throw 'Access to the path is denied.' }
            $splat = @{
                Level        = 'Info'
                Message      = 'Run started.'
                LogPath      = $script:logPath
                RunStart     = $script:runStart
                MinimumLevel = 'Info'
            }

            # -ErrorVariable creates the variable in the scope of the call, so it is read in the same block.
            # It also collects the errors of every command inside the call (here the mock's own throw),
            # so the test counts only the error that Write-HeadStartLog writes.
            $result = InModuleScope HeadStart -Parameters @{ Splat = $splat } {
                param($Splat)
                Write-HeadStartLog @Splat -ErrorAction SilentlyContinue -ErrorVariable logError
                [PSCustomObject]@{
                    Continued  = $true
                    ErrorCount = @($logError.Where({ $_.FullyQualifiedErrorId -like 'HeadStartLogWriteFailed*' })).Count
                }
            }

            $result.Continued | Should -BeTrue
            $result.ErrorCount | Should -Be 1
        }

        It 'writes an error when the log path is a file' {
            $filePath = Join-Path -Path $TestDrive -ChildPath 'not-a-folder.txt'
            Set-Content -LiteralPath $filePath -Value 'x'

            { Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Run started.'; LogPath = $filePath; ErrorAction = 'Stop' } } |
                Should -Throw -ExpectedMessage '*could not write to log file*'
        }
    }

    Context 'with invalid parameters' {
        It 'rejects level <Level>' -ForEach @(
            @{ Level = 'Debug' }
            @{ Level = '' }
        ) {
            { Invoke-WriteLog -Parameters @{ Level = $Level; Message = 'Message.' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects minimum level Debug' {
            { Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Message.'; MinimumLevel = 'Debug' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an empty message' {
            { Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = '' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an empty log path' {
            { Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = 'Message.'; LogPath = '' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an object as message and writes nothing, so its fields never reach the log' {
            $credentialLike = [PSCustomObject]@{ User = 'scanuser'; Password = 'not-a-real-password' }

            { Invoke-WriteLog -Parameters @{ Level = 'Info'; Message = $credentialLike } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            $script:logFile | Should -Not -Exist
        }
    }
}
