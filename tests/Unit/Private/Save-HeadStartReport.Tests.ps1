# Tests for Save-HeadStartReport: writes the text of one report to its file.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Save-HeadStartReport' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Save-HeadStartReport inside the module.
        .DESCRIPTION
            Without parameters: the text 'text' as a .csv file of a run that started on
            21 December 2026, 10:15:30, in a new folder in TestDrive.
        .PARAMETER Change
            Parameters that differ, as a hashtable.
        .EXAMPLE
            Invoke-Save -Change @{ Extension = 'html' }
            Writes a .html file and returns it.
        #>
        function script:Invoke-Save {
            param([hashtable]$Change = @{})

            $splat = @{
                Content    = 'text'
                ReportPath = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
                RunStart   = [DateTimeOffset]::new(2026, 12, 21, 10, 15, 30, [timespan]::FromHours(1))
                Extension  = 'csv'
            }
            foreach ($name in $Change.Keys) {
                $splat[$name] = $Change[$name]
            }
            InModuleScope HeadStart -Parameters @{ Splat = $splat } {
                param($Splat)
                Save-HeadStartReport @Splat
            }
        }
    }

    Context 'the file' {
        It 'is named after the start of the run and the format, in a folder that is created' {
            $folder = Join-Path -Path $TestDrive -ChildPath 'named/deeper'

            $file = Invoke-Save -Change @{ ReportPath = $folder; Extension = 'html' }

            $file | Should -BeOfType [System.IO.FileInfo]
            $file.Name | Should -BeExactly 'HeadStart-20261221-101530.html'
            $file.Directory.FullName | Should -Be (Get-Item -LiteralPath $folder).FullName
        }

        It 'holds exactly the text, as UTF-8 without a byte order mark or an extra line break' {
            $file = Invoke-Save -Change @{ Content = 'caf' + [char]0xE9 + "`nend" }

            [System.IO.File]::ReadAllBytes($file.FullName) | Should -Be @(99, 97, 102, 0xC3, 0xA9, 10, 101, 110, 100)
        }

        It 'replaces an older file with the same name and leaves no other file' {
            $folder = Join-Path -Path $TestDrive -ChildPath 'twice'
            $null = Invoke-Save -Change @{ ReportPath = $folder; Content = 'first' }

            $file = Invoke-Save -Change @{ ReportPath = $folder; Content = 'second' }

            Get-Content -LiteralPath $file.FullName -Raw | Should -BeExactly 'second'
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 1
        }

        It 'reads a relative folder from the current location' {
            Push-Location -LiteralPath $TestDrive
            try {
                $file = Invoke-Save -Change @{ ReportPath = 'relative' }
            } finally {
                Pop-Location
            }

            $file.Directory.FullName | Should -Be (Get-Item -LiteralPath (Join-Path -Path $TestDrive -ChildPath 'relative')).FullName
        }

        It 'treats square brackets in the folder name as normal characters' {
            $file = Invoke-Save -Change @{ ReportPath = Join-Path -Path $TestDrive -ChildPath 'reports [test]' }

            $file.Directory.Name | Should -BeExactly 'reports [test]'
        }
    }

    Context 'a file that cannot be written' {
        It 'writes an error that says what to do, and returns nothing' {
            # A file with the name of the folder: the folder cannot be created.
            $blocked = Join-Path -Path $TestDrive -ChildPath 'blocked'
            Set-Content -LiteralPath $blocked -Value 'not a folder'

            $result = Invoke-Save -Change @{ ReportPath = $blocked } 2>&1

            @($result).Count | Should -Be 1
            $result | Should -BeOfType [System.Management.Automation.ErrorRecord]
            $result.FullyQualifiedErrorId | Should -BeLike 'HeadStartReportWriteFailed*'
            $result.Exception.Message | Should -BeLike "HeadStart could not write the report '*HeadStart-20261221-101530.csv'*ReportPath*"
        }

        It 'keeps the older file and leaves no half-written file when writing stops halfway' {
            $folder = Join-Path -Path $TestDrive -ChildPath 'full'
            $old = Invoke-Save -Change @{ ReportPath = $folder; Content = 'old' }
            # A mock cannot convert the text 'utf8NoBOM' for -Encoding, so that check is left out.
            Mock -ModuleName HeadStart Set-Content -RemoveParameterType 'Encoding' {
                [System.IO.File]::WriteAllText("$LiteralPath", 'half')
                throw 'The disk is full.'
            }

            $result = Invoke-Save -Change @{ ReportPath = $folder; Content = 'new' } 2>&1

            $result.Exception.Message | Should -BeLike '*The disk is full.*'
            @(Get-ChildItem -LiteralPath $folder).Name | Should -Be $old.Name
            Get-Content -LiteralPath $old.FullName -Raw | Should -BeExactly 'old'
        }
    }

    Context 'parameter validation' {
        It 'refuses <Name>' -ForEach @(
            @{ Name = 'an empty text'; Change = @{ Content = '' } }
            @{ Name = 'an empty report path'; Change = @{ ReportPath = '' } }
            @{ Name = 'an extension with a path in it'; Change = @{ Extension = '../csv' } }
            @{ Name = 'an extension with a point'; Change = @{ Extension = '.csv' } }
        ) {
            { Invoke-Save -Change $Change } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
