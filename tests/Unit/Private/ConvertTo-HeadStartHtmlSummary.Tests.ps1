# Tests for ConvertTo-HeadStartHtmlSummary: the summary of a run as a piece of HTML. The numbers were
# counted by hand from the example run in Get-ExampleRun.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertTo-HeadStartHtmlSummary' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds a run result that started on 21 December 2026, 10:15:30 (+01:00).
        .DESCRIPTION
            Creates the hosts, one package per host and package name in the findings, the
            findings, and the action list that belongs to them.
        .PARAMETER HostSpec
            One hashtable per host: Address, and Status and Reason for a host that failed.
        .PARAMETER FindingSpec
            One hashtable per finding: Address, Name (the package) and Status, and for a
            Vulnerable finding the parameters of New-HeadStartFinding that differ.
        .PARAMETER CleanPackage
            Number of extra packages without a finding on the first host.
        .PARAMETER Source
            One hashtable per data source, with the parameters of New-HeadStartSource.
        .EXAMPLE
            Get-TestRun -HostSpec @{ Address = 'host01.example.test' }
            Returns a run with one scanned host and no findings.
        #>
        function script:Get-TestRun {
            param([hashtable[]]$HostSpec, [hashtable[]]$FindingSpec = @(), [int]$CleanPackage = 0, [hashtable[]]$Source = @())

            InModuleScope HeadStart -Parameters @{ HostSpecs = $HostSpec; FindingSpecs = $FindingSpec; Clean = $CleanPackage; SourceSpecs = $Source } {
                param($HostSpecs, $FindingSpecs, $Clean, $SourceSpecs)

                $hosts = [ordered]@{}
                foreach ($spec in $HostSpecs) {
                    $parameters = @{ Port = 22; User = 'scanuser' }
                    if (-not $spec.ContainsKey('Status')) {
                        $parameters += @{ Status = 'Ready'; Ecosystem = 'Debian:12' }
                    }
                    $hosts[$spec.Address] = New-HeadStartHost @parameters @spec
                }

                $packages = [ordered]@{}
                for ($i = 1; $i -le $Clean; $i++) {
                    $packages["clean$i"] = New-HeadStartPackage -TargetHost $hosts[0] -Name "clean$i" -Version '1.0-1' -SourceName "clean$i" -SourceVersion '1.0-1'
                }
                $findings = foreach ($spec in $FindingSpecs) {
                    $key = "$($spec.Address) $($spec.Name)"
                    if (-not $packages.Contains($key)) {
                        $packages[$key] = New-HeadStartPackage -TargetHost $hosts[$spec.Address] -Name $spec.Name -Version '1.0-1' -SourceName $spec.Name -SourceVersion '1.0-1'
                    }
                    if ($spec.Status -eq 'NotAssessed') {
                        New-HeadStartFinding -Package $packages[$key] -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                        continue
                    }
                    $parameters = @{ Status = 'Vulnerable'; OsvIds = @('DSA-0001-1'); OnKev = 'No'; Score = 50.0; Explanation = 'Test.' }
                    foreach ($name in $spec.Keys.Where({ $_ -notin 'Address', 'Name' })) {
                        $parameters[$name] = $spec[$name]
                    }
                    New-HeadStartFinding -Package $packages[$key] @parameters
                }

                $start = [DateTimeOffset]::new(2026, 12, 21, 10, 15, 30, [timespan]::FromHours(1))
                $run = @{
                    Start    = $start
                    End      = $start.AddMinutes(2)
                    Hosts    = @($hosts.Values)
                    Packages = @($packages.Values)
                    Findings = @($findings)
                    Actions  = Get-HeadStartActionList -Finding @($findings)
                    Sources  = @($SourceSpecs.ForEach({ New-HeadStartSource @_ }))
                }
                New-HeadStartRunResult @run
            }
        }

        <#
        .SYNOPSIS
            Test helper: the example run of these tests.
        .DESCRIPTION
            Two scanned hosts and one that failed; five packages, of which one could not be
            assessed; four vulnerabilities: two with an update, one without a patch, and one
            without a CVE and without a known fix.
        .EXAMPLE
            Get-ExampleRun
            Returns the run result.
        #>
        function script:Get-ExampleRun {
            Get-TestRun -CleanPackage 1 -HostSpec @(
                @{ Address = 'host01.example.test' }
                @{ Address = 'host02.example.test' }
                @{ Address = 'host03.example.test'; Status = 'PortUnreachable'; Reason = 'Port 22 is <closed> & "filtered".' }
            ) -FindingSpec @(
                @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3'; Cvss = 7.8; CvssVersion = '3.1'; OnKev = 'Yes'; Score = 79.0 }
                @{ Address = 'host02.example.test'; Name = 'glibc'; Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3'; Cvss = 7.8; CvssVersion = '3.1'; OnKev = 'Yes'; Score = 79.0 }
                @{ Address = 'host01.example.test'; Name = 'openssl'; Cve = 'CVE-2023-5363'; FixedVersion = '3.0.11-1~deb12u2'; Cvss = 7.5; CvssVersion = '3.1'; Score = 37.5 }
                @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2010-4756'; Score = 35.0 }
                @{ Address = 'host01.example.test'; Name = 'openssl'; OsvIds = @('DLA-4213-1'); OnKev = 'Unknown'; Score = 50.0 }
                @{ Address = 'host01.example.test'; Name = 'local-tool'; Status = 'NotAssessed' }
            ) -Source @(
                @{ Name = 'OSV'; Status = 'Fresh'; RetrievedAt = [DateTimeOffset]::new(2026, 12, 21, 9, 15, 40, [timespan]::Zero) }
                @{ Name = 'NVD'; Status = 'Stale'; RetrievedAt = [DateTimeOffset]::new(2026, 12, 18, 8, 0, 0, [timespan]::Zero); Reason = 'HTTP 503 & no answer.' }
                @{ Name = 'KEV'; Status = 'Unavailable'; Reason = 'No answer, and nothing saved.' }
            )
        }

        <#
        .SYNOPSIS
            Test helper: the summary of a run result, as HTML text and read back as XML.
        .DESCRIPTION
            Reading it as XML fails when a tag is not closed or a character is not escaped.
            Returns Html, Xml, Text (the paragraphs) and Numbers (a hashtable of the key numbers).
        .PARAMETER RunResult
            The run result to summarise.
        .EXAMPLE
            (Get-Summary -RunResult (Get-ExampleRun)).Numbers['Updates to install']
            Returns the number of updates.
        #>
        function script:Get-Summary {
            param([object]$RunResult)

            $html = InModuleScope HeadStart -Parameters @{ RunResult = $RunResult } {
                param($RunResult)
                ConvertTo-HeadStartHtmlSummary -RunResult $RunResult
            }
            $xml = [xml]$html
            $numbers = @{}
            foreach ($item in $xml.SelectNodes('//dl/div')) {
                $numbers[$item.dt] = $item.dd
            }
            @{ Html = $html; Xml = $xml; Text = $xml.SelectNodes('//p').ForEach({ $_.InnerText }); Numbers = $numbers }
        }

        <#
        .SYNOPSIS
            Test helper: the rows of the table under a heading, each as one text.
        .PARAMETER Xml
            The summary, read as XML.
        .PARAMETER Heading
            The text of the heading above the table.
        .EXAMPLE
            Get-TableRow -Xml $summary.Xml -Heading 'Hosts not scanned'
            Returns the header row and the other rows, with the cells separated by ' | '.
        #>
        function script:Get-TableRow {
            param([xml]$Xml, [string]$Heading)

            $rows = $Xml.SelectNodes("//h3[.='$Heading']/following-sibling::*[1][self::table]/tr")
            foreach ($row in $rows) {
                @($row.ChildNodes).ForEach({ $_.InnerText }) -join ' | '
            }
        }
    }

    Context 'the example run' {
        BeforeAll {
            $script:summary = Get-Summary -RunResult (Get-ExampleRun)
        }

        It 'is one section of text, with the heading Summary' {
            $script:summary.Html | Should -BeOfType [string]
            $script:summary.Xml.DocumentElement.Name | Should -Be 'section'
            $script:summary.Xml.section.h2 | Should -Be 'Summary'
        }

        It 'starts with how many hosts were scanned, and says what is not known' {
            $script:summary.Text[0] | Should -BeExactly 'The scan of 2026-12-21 10:15 (UTC+01:00) checked 2 of 3 hosts. 1 host could not be scanned, so nothing is known about it.'
        }

        It 'then says what was found and what to do first' {
            $script:summary.Text[1] | Should -BeExactly '4 known vulnerabilities were found on 2 hosts. 1 of these is known to be actively exploited. First update to install: glibc to version 2.36-9+deb12u3 on 2 hosts (Debian:12).'
        }

        It 'counts <Name>: <Expected>' -ForEach @(
            @{ Name = 'Hosts scanned'; Expected = '2 of 3' }
            @{ Name = 'Hosts with a known vulnerability'; Expected = '2' }
            @{ Name = 'Known vulnerabilities'; Expected = '4' } # 4911 (2 hosts), 5363, 4756, DLA
            @{ Name = 'Actively exploited (CISA KEV)'; Expected = '1 (1 not checked)' } # DLA has no CVE
            @{ Name = 'Updates to install'; Expected = '2' } # glibc, openssl
            @{ Name = 'Vulnerabilities without a known fix'; Expected = '2' } # 4756, DLA
            @{ Name = 'Vulnerabilities without a severity score'; Expected = '2' } # 4756, DLA
            @{ Name = 'Packages that could not be checked'; Expected = '1 of 5' } # glibc x2, openssl, local-tool, clean1
        ) {
            $script:summary.Numbers[$Name] | Should -BeExactly $Expected
        }

        It 'lists the host that was not scanned, with the reason' {
            Get-TableRow -Xml $script:summary.Xml -Heading 'Hosts not scanned' | Should -Be @(
                'Host | Port | Problem | Reason'
                'host03.example.test | 22 | SSH port not reachable | Port 22 is <closed> & "filtered".'
            )
        }

        It 'lists the age of each data source, counted from the start of the run' {
            Get-TableRow -Xml $script:summary.Xml -Heading 'Age of the data' | Should -Be @(
                'Source | Status | Data from | Age | Reason'
                'OSV | Up to date | 2026-12-21 10:15 (UTC+01:00) | fetched during the scan | '
                'NVD | Out of date | 2026-12-18 09:00 (UTC+01:00) | 3 days | HTTP 503 & no answer.'
                'KEV | No data |  |  | No answer, and nothing saved.'
            )
        }

        It 'escapes the text of a host and a data source' {
            $script:summary.Html | Should -Match 'Port 22 is &lt;closed&gt; &amp; &quot;filtered&quot;\.'
            $script:summary.Html | Should -Match 'HTTP 503 &amp; no answer\.'
        }
    }

    Context 'the words' {
        It 'uses singular words for one host with one vulnerability' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -FindingSpec @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3' }

            $text = (Get-Summary -RunResult $run).Text

            $text[0] | Should -BeExactly 'The scan of 2026-12-21 10:15 (UTC+01:00) checked 1 of 1 host.'
            $text[1] | Should -BeExactly '1 known vulnerability was found on 1 host. First update to install: glibc to version 2.36-9+deb12u3 on 1 host (Debian:12).'
        }

        It 'takes the first Update action as the first update, also when a NoPatch action comes before it' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -FindingSpec @(
                @{ Address = 'host01.example.test'; Name = 'openssl'; Cve = 'CVE-2023-5363'; Score = 90.0 }
                @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3'; Score = 10.0 }
            )

            (Get-Summary -RunResult $run).Text[1] | Should -BeLike '*First update to install: glibc to version*'
        }

        It 'says so when no fix is known for any vulnerability' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -FindingSpec @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2010-4756' }

            (Get-Summary -RunResult $run).Text[1] | Should -BeExactly '1 known vulnerability was found on 1 host. No fix is known yet, so reduce the risk another way.'
        }

        It 'escapes the name of a package in the text' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -FindingSpec @{ Address = 'host01.example.test'; Name = '<b>glibc</b>'; Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3' }

            $summary = Get-Summary -RunResult $run

            $summary.Html | Should -Not -Match '<b>'
            $summary.Text[1] | Should -BeLike '*First update to install: <b>glibc</b> to version*'
        }
    }

    Context 'actively exploited and no patch yet' {
        BeforeAll {
            $script:threeHosts = @(
                @{ Address = 'host01.example.test' }
                @{ Address = 'host02.example.test' }
                @{ Address = 'host03.example.test' }
            )
            $script:update = @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3'; Score = 10.0 }
        }

        It 'names the vulnerability and the package, and counts only the hosts that have it' {
            # host03 has another vulnerability in the same package, that is not actively exploited.
            $run = Get-TestRun -HostSpec $script:threeHosts -FindingSpec @(
                @{ Address = 'host01.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0001'; OnKev = 'Yes'; Score = 90.0 }
                @{ Address = 'host02.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0001'; OnKev = 'Yes'; Score = 80.0 }
                @{ Address = 'host03.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0002'; Score = 40.0 }
                $script:update
            )

            (Get-Summary -RunResult $run).Text[2] | Should -BeExactly 'Actively exploited and no patch yet: CVE-2024-0001 (openssh) on 2 hosts. Reduce the risk another way.'
        }

        It 'names every one of them, in the order of the findings' {
            $run = Get-TestRun -HostSpec $script:threeHosts -FindingSpec @(
                @{ Address = 'host01.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0009'; OnKev = 'Yes'; Score = 90.0 }
                @{ Address = 'host02.example.test'; Name = 'zlib'; Cve = 'CVE-2024-0001'; OnKev = 'Yes'; Score = 80.0 }
                $script:update
            )

            (Get-Summary -RunResult $run).Text[2] | Should -BeExactly 'Actively exploited and no patch yet: CVE-2024-0009 (openssh) on 1 host; CVE-2024-0001 (zlib) on 1 host. Reduce the risk another way.'
        }

        It 'leaves out the hosts for which a fix is known' {
            $run = Get-TestRun -HostSpec $script:threeHosts -FindingSpec @(
                @{ Address = 'host01.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0001'; OnKev = 'Yes'; Score = 90.0; FixedVersion = '1.0-2' }
                @{ Address = 'host02.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0001'; OnKev = 'Yes'; Score = 90.0 }
            )

            (Get-Summary -RunResult $run).Text[2] | Should -BeExactly 'Actively exploited and no patch yet: CVE-2024-0001 (openssh) on 1 host. Reduce the risk another way.'
        }

        It 'does not repeat the advice when no fix is known for any vulnerability' {
            $run = Get-TestRun -HostSpec $script:threeHosts -FindingSpec @{ Address = 'host01.example.test'; Name = 'openssh'; Cve = 'CVE-2024-0001'; OnKev = 'Yes'; Score = 90.0 }

            $text = (Get-Summary -RunResult $run).Text

            $text[1] | Should -BeExactly '1 known vulnerability was found on 1 host. 1 of these is known to be actively exploited. No fix is known yet, so reduce the risk another way.'
            $text[2] | Should -BeExactly 'Actively exploited and no patch yet: CVE-2024-0001 (openssh) on 1 host.'
        }

        It 'says nothing about it when every actively exploited vulnerability has a fix' {
            (Get-Summary -RunResult (Get-ExampleRun)).Html | Should -Not -Match 'no patch yet'
        }

        It 'escapes the name of the package' {
            $run = Get-TestRun -HostSpec $script:threeHosts -FindingSpec @{ Address = 'host01.example.test'; Name = '<b>openssh</b>'; Cve = 'CVE-2024-0001'; OnKev = 'Yes' }

            $summary = Get-Summary -RunResult $run

            $summary.Html | Should -Not -Match '<b>'
            $summary.Text[2] | Should -BeLike '*CVE-2024-0001 (<b>openssh</b>) on 1 host.'
        }
    }

    Context 'nothing found is never the same as safe' {
        It 'says that nothing is known when every host failed' {
            $run = Get-TestRun -HostSpec @(
                @{ Address = 'host01.example.test'; Status = 'LoginFailed'; Reason = 'Permission denied.' }
                @{ Address = 'host02.example.test'; Status = 'NameNotResolved'; Reason = 'No address found.' }
            )

            $summary = Get-Summary -RunResult $run

            $summary.Text[0] | Should -BeExactly 'The scan of 2026-12-21 10:15 (UTC+01:00) checked 0 of 2 hosts. 2 hosts could not be scanned, so nothing is known about them.'
            $summary.Text[1] | Should -BeExactly 'No package could be checked, so nothing is known about vulnerabilities.'
            $summary.Numbers['Hosts scanned'] | Should -Be '0 of 2'
            @(Get-TableRow -Xml $summary.Xml -Heading 'Hosts not scanned').Count | Should -Be 3
        }

        It 'says that nothing is known when no package could be checked' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -FindingSpec @{ Address = 'host01.example.test'; Name = 'local-tool'; Status = 'NotAssessed' }

            (Get-Summary -RunResult $run).Text[1] | Should -BeExactly 'No package could be checked, so nothing is known about vulnerabilities.'
        }

        It 'limits the good news to the packages that were checked' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -CleanPackage 3 -FindingSpec @{ Address = 'host01.example.test'; Name = 'local-tool'; Status = 'NotAssessed' }

            (Get-Summary -RunResult $run).Text[1] | Should -BeExactly 'No known vulnerabilities were found in the 3 packages that could be checked.'
        }

        It 'says when the KEV catalog was checked for none of the vulnerabilities' {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -FindingSpec @{ Address = 'host01.example.test'; Name = 'glibc'; Cve = 'CVE-2010-4756'; OnKev = 'Unknown' }

            (Get-Summary -RunResult $run).Numbers['Actively exploited (CISA KEV)'] | Should -BeExactly '0 (1 not checked)'
        }
    }

    Context 'hosts and sources' {
        It 'says so when every host was scanned, without a table' {
            $summary = Get-Summary -RunResult (Get-TestRun -HostSpec @{ Address = 'host01.example.test' })

            $summary.Text | Should -Contain 'Every host was scanned.'
            $summary.Xml.SelectNodes('//table').Count | Should -Be 0
        }

        It 'describes the status <Status> as <Expected>' -ForEach @(
            @{ Status = 'NameNotResolved'; Expected = 'Host name not found' }
            @{ Status = 'PortUnreachable'; Expected = 'SSH port not reachable' }
            @{ Status = 'LoginFailed'; Expected = 'Login failed' }
            @{ Status = 'NotSupported'; Expected = 'Operating system not supported' }
            @{ Status = 'CollectFailed'; Expected = 'Package list could not be read' }
        ) {
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test'; Status = $Status; Reason = 'Test.' }

            (Get-TableRow -Xml (Get-Summary -RunResult $run).Xml -Heading 'Hosts not scanned')[1] | Should -BeExactly "host01.example.test | 22 | $Expected | Test."
        }

        It 'writes an age of <Minutes> minutes as <Expected>' -ForEach @(
            @{ Minutes = 0.5; Expected = 'less than a minute' }
            @{ Minutes = 1; Expected = '1 minute' }
            @{ Minutes = 59.9; Expected = '59 minutes' }
            @{ Minutes = 60; Expected = '1 hour' }
            @{ Minutes = 1439; Expected = '23 hours' }
            @{ Minutes = 1440; Expected = '1 day' }
            @{ Minutes = 43200; Expected = '30 days' }
        ) {
            $retrieved = [DateTimeOffset]::new(2026, 12, 21, 10, 15, 30, [timespan]::FromHours(1)).AddMinutes(-$Minutes)
            $run = Get-TestRun -HostSpec @{ Address = 'host01.example.test' } -Source @{ Name = 'OSV'; Status = 'Fresh'; RetrievedAt = $retrieved }

            $row = (Get-TableRow -Xml (Get-Summary -RunResult $run).Xml -Heading 'Age of the data')[1]

            ($row -split ' \| ')[3] | Should -BeExactly $Expected
        }

        It 'says so when no data source was asked' {
            $summary = Get-Summary -RunResult (Get-TestRun -HostSpec @{ Address = 'host01.example.test' })

            $summary.Text | Should -Contain 'No data source was asked.'
        }
    }

    Context 'the same report every time' {
        It 'gives the same text on a computer with other language settings' {
            $run = Get-ExampleRun
            $expected = (Get-Summary -RunResult $run).Html
            $before = [cultureinfo]::CurrentCulture
            try {
                # Arabic (Saudi Arabia) has another calendar and another time separator than English.
                [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo('ar-SA')
                $result = (Get-Summary -RunResult $run).Html
            } finally {
                [cultureinfo]::CurrentCulture = $before
            }

            $result | Should -BeExactly $expected
        }

        It 'uses the same line breaks on every system' {
            (Get-Summary -RunResult (Get-ExampleRun)).Html | Should -Not -Match "`r"
        }
    }

    Context 'parameter validation' {
        It 'refuses an object that is not a HeadStart.RunResult' {
            { InModuleScope HeadStart { ConvertTo-HeadStartHtmlSummary -RunResult ([PSCustomObject]@{ Findings = @() }) } } |
                Should -Throw -ExpectedMessage '*HeadStart.RunResult*'
        }

        It 'refuses a run result of $null' {
            { InModuleScope HeadStart { ConvertTo-HeadStartHtmlSummary -RunResult $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
