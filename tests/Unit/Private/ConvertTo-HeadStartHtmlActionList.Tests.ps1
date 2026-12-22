# Tests for ConvertTo-HeadStartHtmlActionList: the action list as a piece of HTML.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertTo-HeadStartHtmlActionList' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds the actions for findings from short descriptions.
        .DESCRIPTION
            Each description is a hashtable with the values that differ from a glibc finding in
            package libc6 on host01, port 22: CVE-2023-4911 without a fix, not on KEV, score 50.
            A value of $null leaves that field out.
        .PARAMETER Spec
            One hashtable per finding.
        .EXAMPLE
            Get-TestAction -Spec @{ FixedVersion = '2.36-9+deb12u3' }
            Returns one Update action for glibc.
        #>
        function script:Get-TestAction {
            param([hashtable[]]$Spec)

            InModuleScope HeadStart -Parameters @{ Specs = $Spec } {
                param($Specs)

                $hosts = @{}
                $findings = foreach ($spec in $Specs) {
                    $values = @{
                        Address = 'host01.example.test'; Port = 22; Name = 'libc6'; SourceName = 'glibc'
                        Cve = 'CVE-2023-4911'; OsvIds = @('DSA-5514-1'); FixedVersion = $null; OnKev = 'No'; Score = 50.0; Explanation = 'Score 50.0. Test.'
                    }
                    foreach ($key in $spec.Keys) {
                        $values[$key] = $spec[$key]
                    }

                    $hostKey = "$($values.Address) $($values.Port)"
                    if (-not $hosts.ContainsKey($hostKey)) {
                        $hosts[$hostKey] = New-HeadStartHost -Address $values.Address -Port $values.Port -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    }
                    $package = New-HeadStartPackage -TargetHost $hosts[$hostKey] -Name $values.Name -Version '1.0-1' -SourceName $values.SourceName -SourceVersion '1.0-1'
                    $parameters = @{}
                    foreach ($name in 'Cve', 'OsvIds', 'FixedVersion', 'OnKev', 'Score', 'Explanation') {
                        if ($null -ne $values[$name]) {
                            $parameters[$name] = $values[$name]
                        }
                    }
                    New-HeadStartFinding -Package $package -Status 'Vulnerable' @parameters
                }
                foreach ($action in (Get-HeadStartActionList -Finding @($findings))) {
                    $action
                }
            }
        }

        <#
        .SYNOPSIS
            Test helper: the action list as HTML text, and read back as XML.
        .DESCRIPTION
            Reading it as XML fails when a tag is not closed or a character is not escaped.
            Returns Html, Xml, and the list items under each heading: Updates and NoPatch.
        .PARAMETER Action
            The actions to show.
        .EXAMPLE
            (Get-List -Action (Get-TestAction -Spec @{})).NoPatch[0].h4
            Returns the heading of the first action without a patch.
        #>
        function script:Get-List {
            param([object[]]$Action = @())

            $html = InModuleScope HeadStart -Parameters @{ Action = $Action } {
                param($Action)
                ConvertTo-HeadStartHtmlActionList -Action $Action
            }
            $xml = [xml]$html
            @{
                Html    = $html
                Xml     = $xml
                Updates = @($xml.SelectNodes("//h3[.='Updates to install']/following-sibling::*[1][self::ol]/li"))
                NoPatch = @($xml.SelectNodes("//h3[.='No patch yet']/following-sibling::*[1][self::ol]/li"))
            }
        }
    }

    Context 'an update' {
        BeforeAll {
            $script:list = Get-List -Action (Get-TestAction -Spec @(
                    @{ Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3'; OnKev = 'Yes'; Score = 79.0; Explanation = 'Score 79.0. CVSS 7.8 (v3.1).' }
                    @{ Cve = 'CVE-2023-4806'; FixedVersion = '2.36-9+deb12u10'; Score = 29.5; Explanation = 'Score 29.5. CVSS 5.9 (v3.1).' }
                    @{ Cve = 'CVE-2023-4911'; FixedVersion = '2.36-9+deb12u3'; OnKev = 'Yes'; Score = 79.0; Explanation = 'Score 79.0. CVSS 7.8 (v3.1).'; Address = 'host02.example.test'; Port = 2222; Name = 'libc-bin' }
                    @{ Cve = $null; OsvIds = @('DLA-4213-1'); FixedVersion = '2.36-9+deb12u3'; OnKev = 'Unknown'; Score = 60.0 }
                ))
            $script:item = $script:list.Updates[0]
        }

        It 'is one section of text, with the heading Action list' {
            $script:list.Html | Should -BeOfType [string]
            $script:list.Xml.DocumentElement.Name | Should -Be 'section'
            $script:list.Xml.section.h2 | Should -Be 'Action list'
            $script:list.Updates.Count | Should -Be 1
        }

        It 'says which package to update, to which version and on which system' {
            $script:item.h4 | Should -BeExactly 'Update glibc to version 2.36-9+deb12u10 (Debian:12)'
        }

        It 'says why, with the finding that has the highest score' {
            @($script:item.p)[0] | Should -BeExactly 'Most urgent: CVE-2023-4911. Score 79.0. CVSS 7.8 (v3.1).'
        }

        It 'names the vulnerabilities that are actively exploited' {
            @($script:item.p) | Should -Contain 'Actively exploited (CISA KEV): CVE-2023-4911.'
        }

        It 'names the installed packages' {
            @($script:item.p) | Should -Contain 'Installed packages: libc-bin, libc6.'
        }

        It 'lists every host with its port, folded away under the number of hosts' {
            $details = @($script:item.details)[0]

            $details.summary | Should -BeExactly 'On 2 hosts'
            $details.p | Should -BeExactly 'host01.example.test:22, host02.example.test:2222'
        }

        It 'lists everything the update closes, also a vulnerability without a CVE' {
            $details = @($script:item.details)[1]

            $details.summary | Should -BeExactly 'Closes 3 vulnerabilities'
            $details.p | Should -BeExactly 'CVE-2023-4806, CVE-2023-4911, DLA-4213-1'
        }
    }

    Context 'no patch yet' {
        It 'names the CVE and says to reduce the risk another way' {
            $item = (Get-List -Action (Get-TestAction -Spec @{ Cve = 'CVE-2010-4756' })).NoPatch[0]

            $item.h4 | Should -BeExactly 'glibc (Debian:12)'
            @($item.p) | Should -Contain 'No patch yet for CVE-2010-4756, reduce the risk another way.'
            @($item.details)[1].summary | Should -BeExactly '1 vulnerability'
        }

        It 'gives the number of CVEs when there are more, and lists them below' {
            $item = (Get-List -Action (Get-TestAction -Spec @(@{ Cve = 'CVE-2010-4756' }, @{ Cve = 'CVE-2019-9192' }))).NoPatch[0]

            @($item.p) | Should -Contain 'No patch yet for 2 CVEs, reduce the risk another way.'
            @($item.details)[1].p | Should -BeExactly 'CVE-2010-4756, CVE-2019-9192'
        }

        It 'does not claim that there is no patch for a vulnerability without a CVE' {
            $item = (Get-List -Action (Get-TestAction -Spec @{ Cve = $null; OsvIds = @('DLA-4213-1'); OnKev = 'Unknown' })).NoPatch[0]

            @($item.p)[0] | Should -BeExactly 'Most urgent: DLA-4213-1. Score 50.0. Test.'
            @($item.p) | Should -Contain 'No fix known for DLA-4213-1, reduce the risk another way.'
            @($item.p) -like '*No patch yet*' | Should -BeNullOrEmpty
        }

        It 'gives both texts for a CVE and two vulnerabilities without a CVE' {
            $item = (Get-List -Action (Get-TestAction -Spec @(
                        @{ Cve = 'CVE-2010-4756' }
                        @{ Cve = $null; OsvIds = @('DLA-4213-1', 'DSA-0001-1'); OnKev = 'Unknown' }
                    ))).NoPatch[0]

            @($item.p) | Should -Contain 'No patch yet for CVE-2010-4756, reduce the risk another way.'
            @($item.p) | Should -Contain 'No fix known for 2 vulnerabilities without a CVE, reduce the risk another way.'
        }
    }

    Context 'the CISA KEV catalog' {
        It 'says so when the catalog was not checked for every CVE' {
            $item = (Get-List -Action (Get-TestAction -Spec @{ OnKev = 'Unknown' })).NoPatch[0]

            @($item.p) | Should -Contain 'Not every CVE was checked against the CISA KEV catalog.'
        }

        It 'adds no line when every CVE was checked and none is on it' {
            $item = (Get-List -Action (Get-TestAction -Spec @{ OnKev = 'No' })).NoPatch[0]

            @($item.p) -like '*KEV*' | Should -BeNullOrEmpty
        }
    }

    Context 'the two lists' {
        It 'puts updates and actions without a patch in their own list, each in the order of the actions' {
            $actions = Get-TestAction -Spec @(
                @{ SourceName = 'apt'; Score = 90.0 }
                @{ SourceName = 'bash'; Score = 80.0; FixedVersion = '2.0-1' }
                @{ SourceName = 'curl'; Score = 70.0 }
                @{ SourceName = 'dpkg'; Score = 60.0; FixedVersion = '3.0-1' }
            )

            $list = Get-List -Action $actions

            $list.Updates.h4 | Should -Be @('Update bash to version 2.0-1 (Debian:12)', 'Update dpkg to version 3.0-1 (Debian:12)')
            $list.NoPatch.h4 | Should -Be @('apt (Debian:12)', 'curl (Debian:12)')
        }

        It 'says so when there is nothing to list, without claiming that all is safe' {
            $list = Get-List

            $list.Xml.section.p | Should -Be @('No update to install was found.', 'No vulnerability without a patch was found.')
            $list.Xml.SelectNodes('//ol').Count | Should -Be 0
        }
    }

    Context 'the text' {
        It 'puts an IPv6 address between square brackets' {
            $item = (Get-List -Action (Get-TestAction -Spec @{ Address = '2001:db8::1' })).NoPatch[0]

            @($item.details)[0].summary | Should -BeExactly 'On 1 host'
            @($item.details)[0].p | Should -BeExactly '[2001:db8::1]:22'
        }

        It 'escapes text from hosts and data sources: <Field>' -ForEach @(
            @{ Field = 'Name' }
            @{ Field = 'SourceName' }
            @{ Field = 'FixedVersion' }
            @{ Field = 'Explanation' }
            @{ Field = 'OsvIds' }
        ) {
            $spec = @{ Cve = $null; OnKev = 'Unknown'; FixedVersion = '2.0-1' }
            $spec[$Field] = '<script>alert(1)</script>&'

            $list = Get-List -Action (Get-TestAction -Spec $spec)

            $list.Html | Should -Not -Match '<script'
            $list.Html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;&amp;'
        }

        It 'uses the same line breaks on every system' {
            (Get-List -Action (Get-TestAction -Spec @{})).Html | Should -Not -Match "`r"
        }
    }

    Context 'parameter validation' {
        It 'refuses an object that is not a HeadStart.Action' {
            { Get-List -Action @([PSCustomObject]@{ Type = 'Update' }) } | Should -Throw -ExpectedMessage '*HeadStart.Action*'
        }

        It 'refuses actions of $null' {
            { InModuleScope HeadStart { ConvertTo-HeadStartHtmlActionList -Action $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
