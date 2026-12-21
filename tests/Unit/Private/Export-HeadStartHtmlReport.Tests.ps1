# Tests for Export-HeadStartHtmlReport: the complete HTML report of a run.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Export-HeadStartHtmlReport' {
    BeforeAll {
        $script:expectedPath = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/html/example-report.html'

        <#
        .SYNOPSIS
            Test helper: the fixed run result that belongs to the saved report example-report.html.
        .DESCRIPTION
            Two scanned hosts and one that failed, an update, a vulnerability without a patch, a
            package that could not be assessed, and text with HTML characters.
        .PARAMETER AllFailed
            Returns a run in which the only host failed instead.
        .EXAMPLE
            Get-ExampleRun
            Returns the run result.
        #>
        function script:Get-ExampleRun {
            param([switch]$AllFailed)

            InModuleScope HeadStart -Parameters @{ AllFailed = [bool]$AllFailed } {
                param($AllFailed)

                $start = [DateTimeOffset]::new(2026, 12, 21, 10, 15, 30, [timespan]::FromHours(1))
                $failed = New-HeadStartHost -Address 'host03.example.test' -Port 22 -User 'scanuser' -Status 'PortUnreachable' -Reason 'Port 22 is <closed> & "filtered".'
                if ($AllFailed) {
                    return New-HeadStartRunResult -Start $start -End $start.AddMinutes(1) -Hosts $failed -Packages @() -Findings @() -Actions @() -Sources @()
                }

                $hosts = foreach ($name in 'host01', 'host02') {
                    New-HeadStartHost -Address "$name.example.test" -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                }
                $packages = @(
                    New-HeadStartPackage -TargetHost $hosts[0] -Name 'libc6' -Version '2.36-9+deb12u1' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u1' -Running 'Yes'
                    New-HeadStartPackage -TargetHost $hosts[1] -Name 'libc6' -Version '2.36-9+deb12u1' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u1' -Running 'No'
                    New-HeadStartPackage -TargetHost $hosts[0] -Name '<b>tool</b>' -Version '1.0' -SourceName '<b>tool</b>' -SourceVersion '1.0'
                )
                $looney = @{ Status = 'Vulnerable'; Cve = 'CVE-2023-4911'; OsvIds = 'DSA-5514-1'; FixedVersion = '2.36-9+deb12u3'; Cvss = 7.8; CvssVersion = '3.1'; OnKev = 'Yes' }
                $findings = @(
                    New-HeadStartFinding -Package $packages[0] @looney -Score 89.0 -Explanation 'Score 89.0. CVSS 7.8 (v3.1). On the CISA KEV catalog: actively exploited. Runs a service.'
                    New-HeadStartFinding -Package $packages[1] @looney -Score 69.0 -Explanation 'Score 69.0. CVSS 7.8 (v3.1). On the CISA KEV catalog: actively exploited. Does not run a service.'
                    New-HeadStartFinding -Package $packages[1] -Status 'Vulnerable' -Cve 'CVE-2010-4756' -OsvIds 'DEBIAN-CVE-2010-4756' -OnKev 'No' -Score 35.0 `
                        -Explanation 'Score 35.0. Not scored: no CVSS score in the NVD, ranked as CVSS 7.0. Not on the CISA KEV catalog. Does not run a service.'
                    New-HeadStartFinding -Package $packages[2] -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                )
                $sources = @(
                    New-HeadStartSource -Name 'OSV' -Status 'Fresh' -RetrievedAt $start.AddSeconds(12)
                    New-HeadStartSource -Name 'NVD' -Status 'Stale' -RetrievedAt $start.AddDays(-3) -Reason 'HTTP 503 after 4 attempts.'
                    New-HeadStartSource -Name 'KEV' -Status 'Fresh' -RetrievedAt $start.AddHours(-5)
                )
                $run = @{
                    Start = $start; End = $start.AddMinutes(1); Hosts = @($hosts) + $failed; Packages = $packages
                    Findings = $findings; Actions = Get-HeadStartActionList -Finding $findings; Sources = $sources
                }
                New-HeadStartRunResult @run
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Export-HeadStartHtmlReport inside the module.
        .PARAMETER RunResult
            The run result to export.
        .PARAMETER ReportPath
            The report folder, a new folder in TestDrive by default.
        .PARAMETER MaxFindings
            The most rows in the table with all findings.
        .EXAMPLE
            Invoke-Export -RunResult (Get-ExampleRun)
            Writes the HTML file and returns it.
        #>
        function script:Invoke-Export {
            param([object]$RunResult, [string]$ReportPath = (Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))), [int]$MaxFindings = 10)

            InModuleScope HeadStart -Parameters @{ RunResult = $RunResult; ReportPath = $ReportPath; MaxFindings = $MaxFindings } {
                param($RunResult, $ReportPath, $MaxFindings)
                Export-HeadStartHtmlReport -RunResult $RunResult -ReportPath $ReportPath -MaxFindings $MaxFindings
            }
        }
    }

    Context 'the example run' {
        BeforeAll {
            $script:file = Invoke-Export -RunResult (Get-ExampleRun)
            $script:html = Get-Content -LiteralPath $script:file.FullName -Raw
            # Reading it as XML fails when a tag is not closed or a character is not escaped.
            $script:xml = [xml]$script:html
        }

        It 'returns the file, named after the start of the run' {
            $script:file | Should -BeOfType [System.IO.FileInfo]
            $script:file.Name | Should -BeExactly 'HeadStart-20261221-101530.html'
        }

        It 'is exactly the saved report' {
            $script:html | Should -BeExactly (Get-Content -LiteralPath $script:expectedPath -Raw)
        }

        It 'is a complete HTML page in English, with the time of the scan in the title' {
            $script:html | Should -Match '\A<!DOCTYPE html>\n<html lang="en">'
            $script:xml.SelectSingleNode('/html/head/title').InnerText | Should -BeExactly 'HeadStart report 2026-12-21 10:15 (UTC+01:00)'
        }

        It 'has the summary first, then the action list, then all findings, each with a link' {
            $script:xml.SelectNodes('//section/@id').Value | Should -Be @('summary', 'actions', 'findings')
            $script:xml.SelectNodes('//nav/a/@href').Value | Should -Be @('#summary', '#actions', '#findings')
        }

        It 'loads nothing from outside, so it opens offline' {
            $script:xml.SelectNodes('//script | //link | //img | //iframe | //*[@src]').Count | Should -Be 0
            $script:xml.SelectNodes('//style').InnerText | Should -Not -Match 'url\(|@import'
            $script:html | Should -Not -Match 'https?://'
        }

        It 'tells the browser to load and run nothing except its own style' {
            $policy = $script:xml.SelectSingleNode("//meta[@http-equiv='Content-Security-Policy']/@content").Value

            $policy | Should -BeExactly "default-src 'none'; style-src 'unsafe-inline'"
        }

        It 'shows HTML characters in a package name and a reason as text' {
            $script:html | Should -Not -Match '<b>|<closed>'
            $script:html | Should -Match '&lt;b&gt;tool&lt;/b&gt;'
            $script:html | Should -Match '&lt;closed&gt; &amp; &quot;filtered&quot;'
        }
    }

    Context 'the same report every time' {
        It 'gives exactly the same file on a computer with language settings <Culture>' -ForEach @(
            @{ Culture = 'nl-BE' }
            @{ Culture = 'ar-SA' }
        ) {
            $before = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo($Culture)
                $file = Invoke-Export -RunResult (Get-ExampleRun)
            } finally {
                [cultureinfo]::CurrentCulture = $before
            }

            Get-Content -LiteralPath $file.FullName -Raw | Should -BeExactly (Get-Content -LiteralPath $script:expectedPath -Raw)
        }
    }

    Context 'a run in which every host failed' {
        It 'still gives a report, which says that nothing is known' {
            $html = Get-Content -LiteralPath (Invoke-Export -RunResult (Get-ExampleRun -AllFailed)).FullName -Raw

            $html | Should -Match 'checked 0 of 1 host\. 1 host could not be scanned'
            $html | Should -Match 'No package could be checked, so nothing is known about vulnerabilities\.'
            $html | Should -Match 'host03\.example\.test'
            $html | Should -Match 'There are no findings\.'
        }
    }

    Context 'more findings than the maximum' {
        It 'shortens only the table: the summary and the action list are the same' {
            $short = [xml](Get-Content -LiteralPath (Invoke-Export -RunResult (Get-ExampleRun) -MaxFindings 1).FullName -Raw)
            $full = [xml](Get-Content -LiteralPath $script:expectedPath -Raw)

            $short.SelectNodes("//section[@id='findings']//tr").Count | Should -Be 2
            $short.SelectSingleNode("//section[@id='findings']").InnerText | Should -Match 'the 1 most urgent of 4 findings'
            foreach ($id in 'summary', 'actions') {
                $short.SelectSingleNode("//section[@id='$id']").OuterXml | Should -BeExactly $full.SelectSingleNode("//section[@id='$id']").OuterXml
            }
        }
    }

    Context 'errors and parameter validation' {
        It 'refuses a maximum of <Value> findings' -ForEach @(@{ Value = 0 }, @{ Value = 100001 }) {
            { Invoke-Export -RunResult (Get-ExampleRun) -MaxFindings $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'writes an error and returns nothing when the file cannot be written' {
            $blocked = Join-Path -Path $TestDrive -ChildPath 'blocked'
            Set-Content -LiteralPath $blocked -Value 'not a folder'

            $result = Invoke-Export -RunResult (Get-ExampleRun) -ReportPath $blocked 2>&1

            @($result).Count | Should -Be 1
            $result.FullyQualifiedErrorId | Should -BeLike 'HeadStartReportWriteFailed*'
        }

        It 'refuses an object that is not a HeadStart.RunResult' {
            { Invoke-Export -RunResult ([PSCustomObject]@{ Findings = @() }) } | Should -Throw -ExpectedMessage '*HeadStart.RunResult*'
        }

        It 'refuses an empty report path' {
            { Invoke-Export -RunResult (Get-ExampleRun) -ReportPath '' } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
