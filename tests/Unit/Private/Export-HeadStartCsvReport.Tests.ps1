# Tests for Export-HeadStartCsvReport: the findings of a run in a CSV file.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Export-HeadStartCsvReport' {
    BeforeAll {
        $script:header = '"Score","Status","Host","Port","Ecosystem","Package","Version","SourcePackage","SourceVersion","Cve","OsvIds","FixedVersion","Cvss","CvssVersion","OnKev","Running","Explanation"'

        <#
        .SYNOPSIS
            Test helper: builds a run result that started on 21 December 2026, 10:15:30.
        .DESCRIPTION
            One host, host01, with one package, libssl3. The run result holds one scored finding,
            then one NotAssessed finding per explanation. With -HostFailed the host could not be
            reached, so there are no packages and no findings.
        .PARAMETER Explanation
            The explanations of the NotAssessed findings.
        .PARAMETER HostFailed
            Builds a run in which the only host could not be reached.
        .EXAMPLE
            Get-TestRunResult -Explanation 'Package unknown to OSV.'
            Returns a run result with two findings.
        #>
        function script:Get-TestRunResult {
            param([string[]]$Explanation = @(), [switch]$HostFailed)

            InModuleScope HeadStart -Parameters @{ Texts = $Explanation; HostFailed = [bool]$HostFailed } {
                param($Texts, $HostFailed)

                $start = [DateTimeOffset]::new(2026, 12, 21, 10, 15, 30, [timespan]::FromHours(1))
                $run = @{ Start = $start; End = $start.AddMinutes(1); Packages = @(); Findings = @(); Actions = @(); Sources = @() }
                if ($HostFailed) {
                    $run.Hosts = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'PortUnreachable' -Reason 'Port 22 is closed.'
                    return New-HeadStartRunResult @run
                }

                $run.Hosts = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $run.Packages = New-HeadStartPackage -TargetHost $run.Hosts -Name 'libssl3' -Version '3.0.9-1' -SourceName 'openssl' -SourceVersion '3.0.9-1' -Running 'No'
                $run.Findings = @(
                    New-HeadStartFinding -Package $run.Packages -Status 'Vulnerable' -Cve 'CVE-2023-5363' -OsvIds 'DSA-5532-1' `
                        -FixedVersion '3.0.11-1~deb12u2' -Cvss 7.5 -CvssVersion '3.1' -OnKev 'No' -Score 37.5 -Explanation 'Score 37.5, CVSS 7.5.'
                    foreach ($text in $Texts) {
                        New-HeadStartFinding -Package $run.Packages -Status 'NotAssessed' -Explanation $text
                    }
                )
                New-HeadStartRunResult @run
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Export-HeadStartCsvReport inside the module.
        .PARAMETER RunResult
            The run result to export.
        .PARAMETER ReportPath
            The report folder, a new folder in TestDrive by default.
        .PARAMETER Delimiter
            The delimiter; the function's own default when left out.
        .EXAMPLE
            Invoke-Export -RunResult (Get-TestRunResult)
            Writes the CSV file and returns it.
        #>
        function script:Invoke-Export {
            param(
                [object]$RunResult,
                [string]$ReportPath = (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))),
                [string]$Delimiter
            )

            $splat = @{ RunResult = $RunResult; ReportPath = $ReportPath }
            if ($Delimiter) {
                $splat.Delimiter = $Delimiter
            }
            InModuleScope HeadStart -Parameters @{ Splat = $splat } {
                param($Splat)
                Export-HeadStartCsvReport @Splat
            }
        }
    }

    Context 'the file' {
        It 'writes a header and one line per finding, in the order of the run result' {
            $file = Invoke-Export -RunResult (Get-TestRunResult -Explanation 'Package unknown to OSV.')

            Get-Content -LiteralPath $file.FullName | Should -Be @(
                $script:header
                '"37.5","Vulnerable","host01.example.test","22","Debian:12","libssl3","3.0.9-1","openssl","3.0.9-1","CVE-2023-5363","DSA-5532-1","3.0.11-1~deb12u2","7.5","3.1","No","No","Score 37.5, CVSS 7.5."'
                '"","NotAssessed","host01.example.test","22","Debian:12","libssl3","3.0.9-1","openssl","3.0.9-1","","","","","","","No","Package unknown to OSV."'
            )
        }

        It 'returns the file, named after the start of the run' {
            $folder = Join-Path -Path $TestDrive -ChildPath 'named/deeper'

            $file = Invoke-Export -RunResult (Get-TestRunResult) -ReportPath $folder

            $file | Should -BeOfType [System.IO.FileInfo]
            $file.Name | Should -BeExactly 'HeadStart-20261221-101530.csv'
            $file.Directory.FullName | Should -Be (Get-Item -LiteralPath $folder).FullName
        }

        It 'reads a relative folder from the current location' {
            Push-Location -LiteralPath $TestDrive
            try {
                $file = Invoke-Export -RunResult (Get-TestRunResult) -ReportPath 'relative'
            } finally {
                Pop-Location
            }

            $file.Directory.FullName | Should -Be (Get-Item -LiteralPath (Join-Path -Path $TestDrive -ChildPath 'relative')).FullName
        }

        It 'treats square brackets in the folder name as normal characters' {
            $file = Invoke-Export -RunResult (Get-TestRunResult) -ReportPath (Join-Path -Path $TestDrive -ChildPath 'reports [test]')

            $file.Directory.Name | Should -BeExactly 'reports [test]'
            $file.Exists | Should -BeTrue
        }

        It 'uses a semicolon when asked, and keeps the point in numbers' {
            $file = Invoke-Export -RunResult (Get-TestRunResult) -Delimiter ';'

            $lines = Get-Content -LiteralPath $file.FullName
            $lines[0] | Should -BeExactly ($script:header -replace ',', ';')
            $lines[1] | Should -BeLike '"37.5";"Vulnerable";*'
        }

        It 'writes only the header when no host could be scanned' {
            $file = Invoke-Export -RunResult (Get-TestRunResult -HostFailed)

            Get-Content -LiteralPath $file.FullName | Should -Be $script:header
        }

        It 'ends every line with a carriage return and a line feed, on every system' {
            $file = Invoke-Export -RunResult (Get-TestRunResult -Explanation 'Package unknown to OSV.')

            $text = Get-Content -LiteralPath $file.FullName -Raw
            [regex]::Matches($text, "`r`n").Count | Should -Be 3
            [regex]::Matches($text, "(?<!`r)`n").Count | Should -Be 0
            $text.EndsWith("`r`n") | Should -BeTrue
        }

        It 'gives exactly the same bytes for the same run result, and leaves no other file' {
            $result = Get-TestRunResult -Explanation 'Package unknown to OSV.'
            $folder = Join-Path -Path $TestDrive -ChildPath 'twice'

            $first = (Get-FileHash -LiteralPath (Invoke-Export -RunResult $result -ReportPath $folder).FullName).Hash
            $second = (Get-FileHash -LiteralPath (Invoke-Export -RunResult $result -ReportPath $folder).FullName).Hash

            $second | Should -Be $first
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 1
        }
    }

    Context 'special characters' {
        It 'gives back the same text with Import-Csv: <Text>' -ForEach @(
            @{ Text = 'a "quoted" word, and a comma' }
            @{ Text = 'one;two' }
            @{ Text = 'caf' + [char]0xE9 }
        ) {
            $file = Invoke-Export -RunResult (Get-TestRunResult -Explanation $Text)

            (Import-Csv -LiteralPath $file.FullName)[1].Explanation | Should -BeExactly $Text
        }

        It 'puts a quote before a text that a spreadsheet could run as a formula: <Name>' -ForEach @(
            @{ Name = '='; Text = '=1+2' }
            @{ Name = '+'; Text = '+1' }
            @{ Name = '-'; Text = '-1' }
            @{ Name = '@'; Text = '@SUM(A1)' }
            @{ Name = 'tab'; Text = "`t=1+2" }
            @{ Name = 'full-width ='; Text = [char]0xFF1D + '1+2' }
        ) {
            $file = Invoke-Export -RunResult (Get-TestRunResult -Explanation $Text)

            (Import-Csv -LiteralPath $file.FullName)[1].Explanation | Should -BeExactly "'$Text"
        }

        It 'does not change a text with one of those characters further on' {
            $file = Invoke-Export -RunResult (Get-TestRunResult -Explanation 'a=1+2-3@4')

            (Import-Csv -LiteralPath $file.FullName)[1].Explanation | Should -BeExactly 'a=1+2-3@4'
        }
    }

    Context 'a file that cannot be written' {
        It 'writes an error that says what to do, and returns nothing' {
            # A file with the name of the folder: the folder cannot be created.
            $blocked = Join-Path -Path $TestDrive -ChildPath 'blocked'
            Set-Content -LiteralPath $blocked -Value 'not a folder'

            $result = Invoke-Export -RunResult (Get-TestRunResult) -ReportPath $blocked 2>&1

            @($result).Count | Should -Be 1
            $result | Should -BeOfType [System.Management.Automation.ErrorRecord]
            $result.FullyQualifiedErrorId | Should -BeLike 'HeadStartReportWriteFailed*'
            $result.Exception.Message | Should -BeLike '*could not write*ReportPath*'
        }

        It 'leaves no half-written file behind when writing stops halfway' {
            # A mock cannot convert the text 'utf8NoBOM' for -Encoding, so that check is left out.
            Mock -ModuleName HeadStart Set-Content -RemoveParameterType 'Encoding' {
                [System.IO.File]::WriteAllText("$LiteralPath", 'half')
                throw 'The disk is full.'
            }
            $folder = Join-Path -Path $TestDrive -ChildPath 'full'

            $result = Invoke-Export -RunResult (Get-TestRunResult) -ReportPath $folder 2>&1

            $result.Exception.Message | Should -BeLike '*The disk is full.*'
            @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 0
        }
    }

    Context 'parameter validation' {
        It 'refuses an object that is not a HeadStart.RunResult' {
            { Invoke-Export -RunResult ([PSCustomObject]@{ Findings = @() }) } |
                Should -Throw -ExpectedMessage '*HeadStart.RunResult*'
        }

        It 'refuses an empty report path' {
            { Invoke-Export -RunResult (Get-TestRunResult) -ReportPath '' } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses another delimiter' {
            { Invoke-Export -RunResult (Get-TestRunResult) -Delimiter '|' } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
