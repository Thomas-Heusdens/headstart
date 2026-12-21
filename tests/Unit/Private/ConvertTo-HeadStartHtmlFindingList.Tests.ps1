# Tests for ConvertTo-HeadStartHtmlFindingList: every finding in one HTML table.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertTo-HeadStartHtmlFindingList' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: one scored finding and one NotAssessed finding in libssl3 on host01.
        .PARAMETER Explanation
            The explanation of the NotAssessed finding.
        .EXAMPLE
            Get-TestFinding
            Returns the two findings.
        #>
        function script:Get-TestFinding {
            param([string]$Explanation = 'Package unknown to OSV.')

            InModuleScope HeadStart -Parameters @{ Text = $Explanation } {
                param($Text)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libssl3' -Version '3.0.9-1' -SourceName 'openssl' -SourceVersion '3.0.9-1' -Running 'No'
                New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-5363' -OsvIds 'DSA-5532-1' `
                    -FixedVersion '3.0.11-1~deb12u2' -Cvss 7.5 -CvssVersion '3.1' -OnKev 'No' -Score 37.5 -Explanation 'Score 37.5.'
                New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation $Text
            }
        }

        <#
        .SYNOPSIS
            Test helper: the list as HTML text, and read back as XML.
        .DESCRIPTION
            Reading it as XML fails when a tag is not closed or a character is not escaped.
        .PARAMETER Finding
            The findings to show.
        .PARAMETER MaxFindings
            The most rows in the table.
        .EXAMPLE
            (Get-List -Finding (Get-TestFinding)).Xml.section.h2
            Returns the heading.
        #>
        function script:Get-List {
            param([object[]]$Finding = @(), [int]$MaxFindings = 10)

            $html = InModuleScope HeadStart -Parameters @{ Finding = $Finding; MaxFindings = $MaxFindings } {
                param($Finding, $MaxFindings)
                ConvertTo-HeadStartHtmlFindingList -Finding $Finding -MaxFindings $MaxFindings
            }
            @{ Html = $html; Xml = [xml]$html }
        }
    }

    It 'is one section of text, with the heading All findings' {
        $list = Get-List -Finding (Get-TestFinding)

        $list.Html | Should -BeOfType [string]
        $list.Xml.DocumentElement.Name | Should -Be 'section'
        $list.Xml.section.h2 | Should -Be 'All findings'
    }

    It 'has one row per finding, in the order they were given, with the same fields as the CSV report' {
        $findings = Get-TestFinding
        $expected = InModuleScope HeadStart -Parameters @{ Finding = $findings } {
            param($Finding)
            $rows = @($Finding | ConvertTo-HeadStartFindingRow)
            $rows[0].PSObject.Properties.Name -join '|'
            foreach ($row in $rows) {
                $row.PSObject.Properties.Value -join '|'
            }
        }

        $rows = (Get-List -Finding $findings).Xml.SelectNodes('//tr')

        $rows.Count | Should -Be 3
        $rows.ForEach({ @($_.ChildNodes).ForEach({ $_.InnerText }) -join '|' }) | Should -Be $expected
    }

    It 'escapes text from hosts and data sources' {
        $list = Get-List -Finding (Get-TestFinding -Explanation '<script>alert(1)</script>&')

        $list.Html | Should -Not -Match '<script'
        $list.Html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;&amp;'
    }

    It 'says so when there are no findings, without a table' {
        $list = Get-List

        $list.Xml.section.p | Should -BeExactly 'There are no findings.'
        $list.Xml.SelectNodes('//table').Count | Should -Be 0
    }

    It 'shows only the first findings when there are more than the maximum, and says how many are left out' {
        # Five findings: Vulnerable, NotAssessed, Vulnerable, NotAssessed, Vulnerable.
        $findings = @(Get-TestFinding) + @(Get-TestFinding) + @(Get-TestFinding)[0]

        $list = Get-List -Finding $findings -MaxFindings 2

        $list.Xml.SelectNodes('//tr/td[2]').InnerText | Should -Be @('Vulnerable', 'NotAssessed')
        $list.Xml.SelectSingleNode('//p/strong').InnerText |
            Should -BeExactly 'This table is not complete: it shows the 2 most urgent of 5 findings. The CSV report has all of them.'
    }

    It 'shows every finding and no such sentence when there are exactly as many as the maximum' {
        $list = Get-List -Finding (Get-TestFinding) -MaxFindings 2

        $list.Xml.SelectNodes('//tr/td[2]').Count | Should -Be 2
        $list.Html | Should -Not -Match 'not complete'
    }

    It 'refuses a maximum of <Value>' -ForEach @(@{ Value = 0 }, @{ Value = 100001 }) {
        { Get-List -Finding (Get-TestFinding) -MaxFindings $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
    }

    It 'uses the same line breaks on every system' {
        (Get-List -Finding (Get-TestFinding)).Html | Should -Not -Match "`r"
    }

    It 'refuses an object that is not a HeadStart.Finding' {
        { Get-List -Finding @([PSCustomObject]@{ Cve = 'CVE-2023-5363' }) } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
    }

    It 'refuses findings of $null' {
        { InModuleScope HeadStart { ConvertTo-HeadStartHtmlFindingList -Finding $null -MaxFindings 10 } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*'
    }
}
