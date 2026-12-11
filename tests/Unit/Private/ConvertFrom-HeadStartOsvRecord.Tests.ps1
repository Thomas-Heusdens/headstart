# Tests for ConvertFrom-HeadStartOsvRecord: reads the CVEs and the fixed version for one installed
# package version from one OSV record. The records in tests/Fixtures/osv/ are real OSV answers;
# the small records written in the tests below cover the cases the real ones do not show.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $script:fixtureDirectory = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/osv'
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-HeadStartOsvRecord' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: reads a JSON text the way Get-HeadStartOsvRecord does.
        .DESCRIPTION
            Returns the record as a hashtable, made with ConvertFrom-Json -AsHashtable -NoEnumerate.
        .PARAMETER Json
            The JSON text of one record.
        .EXAMPLE
            ConvertTo-Record -Json '{"id":"TEST-1"}'
            Returns a hashtable with the key id.
        #>
        function script:ConvertTo-Record {
            param([string]$Json)
            $Json | ConvertFrom-Json -AsHashtable -NoEnumerate
        }

        <#
        .SYNOPSIS
            Test helper: reads one record from tests/Fixtures/osv/.
        .DESCRIPTION
            Returns the saved OSV record vuln-<Id>.json as a hashtable.
        .PARAMETER Id
            The record ID, such as DLA-4975-1.
        .EXAMPLE
            Read-Fixture -Id 'DLA-4975-1'
            Returns the saved record DLA-4975-1.
        #>
        function script:Read-Fixture {
            param([string]$Id)
            $path = Join-Path -Path $script:fixtureDirectory -ChildPath "vuln-$Id.json"
            ConvertTo-Record -Json (Get-Content -LiteralPath $path -Raw)
        }

        <#
        .SYNOPSIS
            Test helper: builds a small record for the package demo in Debian:12.
        .DESCRIPTION
            Returns a record with the given ID, aliases and upstream fields and the given
            affected list (as JSON text), read like a real OSV answer.
        .PARAMETER Id
            The record ID.
        .PARAMETER AffectedJson
            The JSON text of the affected list.
        .PARAMETER Extra
            More JSON fields for the record, such as "aliases":["CVE-2024-1234"].
        .EXAMPLE
            New-Record -AffectedJson '[]'
            Returns a record TEST-1 without affected packages.
        #>
        function script:New-Record {
            param(
                [string]$Id = 'TEST-1',
                [string]$AffectedJson = '[]',
                [string]$Extra = ''
            )
            $more = if ($Extra) { ",$Extra" } else { '' }
            ConvertTo-Record -Json ('{{"id":"{0}","affected":{1}{2}}}' -f $Id, $AffectedJson, $more)
        }

        <#
        .SYNOPSIS
            Test helper: the JSON text of one affected entry with one ECOSYSTEM range.
        .DESCRIPTION
            Returns an affected entry for the given ecosystem and package, with the event
            introduced 0 and one fixed event per given version.
        .PARAMETER Fixed
            The fixed versions of the range.
        .PARAMETER Ecosystem
            The ecosystem of the entry.
        .PARAMETER Name
            The package name of the entry.
        .EXAMPLE
            New-AffectedJson -Fixed '1.0-3'
            Returns the entry for demo in Debian:12, fixed in 1.0-3.
        #>
        function script:New-AffectedJson {
            param(
                [string[]]$Fixed = @(),
                [string]$Ecosystem = 'Debian:12',
                [string]$Name = 'demo'
            )
            $events = @('{"introduced":"0"}') + @($Fixed | ForEach-Object { '{{"fixed":"{0}"}}' -f $_ })
            '{{"package":{{"ecosystem":"{0}","name":"{1}"}},"ranges":[{{"type":"ECOSYSTEM","events":[{2}]}}]}}' -f $Ecosystem, $Name, ($events -join ',')
        }

        <#
        .SYNOPSIS
            Test helper: runs ConvertFrom-HeadStartOsvRecord inside the module.
        .DESCRIPTION
            Returns everything the function wrote: the result, and any error or warning, taken
            from the streams with 2>&1 and 3>&1.
        .PARAMETER Record
            The OSV record.
        .PARAMETER Ecosystem
            The ecosystem of the installed package.
        .PARAMETER Name
            The source package name.
        .PARAMETER Version
            The installed source version.
        .EXAMPLE
            Convert-Record -Record (Read-Fixture -Id 'DLA-4975-1') -Name 'glibc' -Version '2.36-9'
            Reads the record for glibc 2.36-9 in Debian:12.
        #>
        function script:Convert-Record {
            param(
                [hashtable]$Record,
                [string]$Ecosystem = 'Debian:12',
                [string]$Name = 'demo',
                [string]$Version = '1.0-2'
            )
            $arguments = @{ Record = $Record; Ecosystem = $Ecosystem; Name = $Name; Version = $Version }
            InModuleScope HeadStart -Parameters $arguments {
                param($Record, $Ecosystem, $Name, $Version)
                ConvertFrom-HeadStartOsvRecord -Record $Record -Ecosystem $Ecosystem -Name $Name -Version $Version 2>&1 3>&1
            }
        }
    }

    Context 'with real OSV records' {
        It 'reads a Debian advisory: its CVEs from upstream and the fixed version above the installed one' {
            $output = @(Convert-Record -Record (Read-Fixture -Id 'DLA-4975-1') -Name 'glibc' -Version '2.36-9+deb12u14')

            $output.Count | Should -Be 1
            $output[0] | Should -BeOfType ([hashtable])
            $output[0].Id | Should -BeExactly 'DLA-4975-1'
            $output[0].Cves | Should -BeExactly @('CVE-2026-115819', 'CVE-2026-121758', 'CVE-2026-126765', 'CVE-2026-136270')
            $output[0].FixedVersion | Should -BeExactly '2.36-9+deb12u15'
        }

        It 'returns exactly the keys Id, Cves and FixedVersion' {
            $result = Convert-Record -Record (Read-Fixture -Id 'DLA-4975-1') -Name 'glibc' -Version '2.36-9+deb12u14'

            @($result.Keys | Sort-Object) | Should -BeExactly @('Cves', 'FixedVersion', 'Id')
        }

        It 'takes the fixed version of the exact ecosystem, not of another Ubuntu release' {
            $result = Convert-Record -Record (Read-Fixture -Id 'USN-9444-1') -Ecosystem 'Ubuntu:24.04:LTS' -Name 'util-linux' -Version '2.39.3-9ubuntu6.6'

            $result.Id | Should -BeExactly 'USN-9444-1'
            $result.Cves | Should -BeExactly @('CVE-2026-76642', 'CVE-2026-78408')
            $result.FixedVersion | Should -BeExactly '2.39.3-9ubuntu6.7'
        }

        It 'gives no fixed version for an Ubuntu CVE record without a fix' {
            $result = Convert-Record -Record (Read-Fixture -Id 'UBUNTU-CVE-2016-2781') -Ecosystem 'Ubuntu:24.04:LTS' -Name 'coreutils' -Version '9.4-3ubuntu6.3'

            $result.Cves | Should -BeExactly @('CVE-2016-2781')
            $result.FixedVersion | Should -BeNullOrEmpty
        }

        It 'gives no fixed version for a Debian CVE record without a fix' {
            $result = Convert-Record -Record (Read-Fixture -Id 'DEBIAN-CVE-2010-4756') -Name 'glibc' -Version '2.36-9'

            $result.Cves | Should -BeExactly @('CVE-2010-4756')
            $result.FixedVersion | Should -BeNullOrEmpty
        }

        It 'gives an empty CVE list, still as a string array, for a record without a CVE' {
            $result = Convert-Record -Record (Read-Fixture -Id 'DLA-4213-1') -Ecosystem 'Debian:11' -Name 'curl' -Version '7.74.0-1.3+deb11u14'

            $result.Id | Should -BeExactly 'DLA-4213-1'
            , $result.Cves | Should -BeOfType ([string[]])
            $result.Cves.Count | Should -Be 0
            $result.FixedVersion | Should -BeExactly '7.74.0-1.3+deb11u15'
        }

        It 'keeps the CVE list a string array when there is one CVE' {
            $result = Convert-Record -Record (Read-Fixture -Id 'DEBIAN-CVE-2010-4756') -Name 'glibc' -Version '2.36-9'

            , $result.Cves | Should -BeOfType ([string[]])
            $result.Cves.Count | Should -Be 1
        }

        It 'writes no error and no warning' {
            $output = @(Convert-Record -Record (Read-Fixture -Id 'USN-9444-1') -Ecosystem 'Ubuntu:24.04:LTS' -Name 'util-linux' -Version '2.39.3-9ubuntu6.6')

            @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }).Count | Should -Be 0
            @($output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Count | Should -Be 0
        }
    }

    Context 'finding the CVEs' {
        It 'takes the record ID itself when it is a CVE' {
            $result = Convert-Record -Record (New-Record -Id 'CVE-2024-1234')

            $result.Cves | Should -BeExactly @('CVE-2024-1234')
        }

        It 'reads aliases and upstream, in the order of the record, each CVE once' {
            $record = New-Record -Id 'CVE-2024-1234' -Extra '"aliases":["CVE-2024-9999","CVE-2024-1234"],"upstream":["CVE-2024-10000","CVE-2024-9999"]'

            $result = Convert-Record -Record $record

            $result.Cves | Should -BeExactly @('CVE-2024-1234', 'CVE-2024-9999', 'CVE-2024-10000')
        }

        It 'ignores IDs that are not exactly a CVE ID' {
            $record = New-Record -Extra '"aliases":["GHSA-xxxx-yyyy-zzzz","cve-2024-1234","CVE-2024-1234 ","CVE-24-1234","CVE-2024-123","DEBIAN-CVE-2024-1234"],"upstream":["UBUNTU-CVE-2024-1234"]'

            $result = Convert-Record -Record $record

            $result.Cves.Count | Should -Be 0
        }

        It 'does not take CVEs from related: those are other vulnerabilities' {
            $record = New-Record -Extra '"related":["CVE-2024-1234"]'

            $result = Convert-Record -Record $record

            $result.Cves.Count | Should -Be 0
        }

        It 'skips aliases or upstream that are not a list, and values that are not text' {
            $record = New-Record -Extra '"aliases":"CVE-2024-1111","upstream":[42,null,{"id":"CVE-2024-2222"},"CVE-2024-3333"]'

            $result = Convert-Record -Record $record

            $result.Cves | Should -BeExactly @('CVE-2024-3333')
        }
    }

    Context 'finding the fixed version' {
        It 'takes the lowest fixed version above the installed one, across ranges and entries' {
            $affected = '[{0},{1}]' -f (New-AffectedJson -Fixed '1.0-1', '1.0-5'), (New-AffectedJson -Fixed '1.0-3')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeExactly '1.0-3'
        }

        It 'compares by Debian rules, not as text' {
            $affected = '[{0}]' -f (New-AffectedJson -Fixed '1.0-10', '1.0-9')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeExactly '1.0-9'
        }

        It 'gives no fixed version when every fixed version is the installed one or older' {
            $affected = '[{0}]' -f (New-AffectedJson -Fixed '1.0-1', '1.0-2')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeNullOrEmpty
        }

        It 'ignores entries of another ecosystem, another package, or a name in other letter case' {
            $entries = @(
                New-AffectedJson -Fixed '1.0-3' -Ecosystem 'Ubuntu:Pro:24.04:LTS'
                New-AffectedJson -Fixed '1.0-4' -Ecosystem 'Debian:13'
                New-AffectedJson -Fixed '1.0-5' -Name 'demo-utils'
                New-AffectedJson -Fixed '1.0-6' -Name 'Demo'
            )
            $affected = '[{0}]' -f ($entries -join ',')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeNullOrEmpty
        }

        It 'only reads ECOSYSTEM ranges, and only fixed events' {
            $ranges = @(
                '{"type":"GIT","repo":"https://git.example.test/demo","events":[{"introduced":"0"},{"fixed":"1.0-3"}]}'
                '{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0-4"}]}'
                '{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"1.0-5"},{"limit":"1.0-6"}]}'
                '{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0-8"}]}'
            )
            $affected = '[{{"package":{{"ecosystem":"Debian:12","name":"demo"}},"ranges":[{0}]}}]' -f ($ranges -join ',')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeExactly '1.0-8'
        }

        It 'skips a fixed value that is not a Debian version number and still uses a valid one' {
            $affected = '[{0}]' -f (New-AffectedJson -Fixed '1.0 rc1', '-1', '1.0-7')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeExactly '1.0-7'
        }

        It 'gives no fixed version, and no error, when the installed version cannot be compared' {
            $affected = '[{0}]' -f (New-AffectedJson -Fixed '1.0-7')

            $output = @(Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-')

            $output.Count | Should -Be 1
            $output[0].FixedVersion | Should -BeNullOrEmpty
        }

        It 'skips parts of affected that are not in the form of the OSV format' {
            $entries = @(
                '42'
                '"text"'
                '{"package":"demo"}'
                '{"package":{"ecosystem":"Debian:12","name":"demo"},"ranges":{"type":"ECOSYSTEM"}}'
                '{"package":{"ecosystem":"Debian:12","name":"demo"},"ranges":["x",{"type":"ECOSYSTEM","events":"x"},{"type":"ECOSYSTEM","events":["x",{"fixed":7},{"fixed":null}]}]}'
                New-AffectedJson -Fixed '1.0-9'
            )
            $affected = '[{0}]' -f ($entries -join ',')

            $result = Convert-Record -Record (New-Record -AffectedJson $affected) -Version '1.0-2'

            $result.FixedVersion | Should -BeExactly '1.0-9'
        }

        It 'gives no fixed version when affected is missing or not a list' {
            $missing = ConvertTo-Record -Json '{"id":"TEST-1"}'
            $notList = ConvertTo-Record -Json '{"id":"TEST-1","affected":{"package":{"ecosystem":"Debian:12","name":"demo"}}}'

            (Convert-Record -Record $missing).FixedVersion | Should -BeNullOrEmpty
            (Convert-Record -Record $notList).FixedVersion | Should -BeNullOrEmpty
        }
    }

    Context 'refusing invalid input' {
        It 'refuses a record without a text ID: <Case>' -ForEach @(
            @{ Case = 'no id'; Json = '{"affected":[]}' }
            @{ Case = 'empty id'; Json = '{"id":""}' }
            @{ Case = 'id not text'; Json = '{"id":42}' }
        ) {
            $record = ConvertTo-Record -Json $Json

            { Convert-Record -Record $record } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an ecosystem whose version numbers are not Debian version numbers' {
            { Convert-Record -Record (New-Record) -Ecosystem 'PyPI' } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an empty <Parameter>' -ForEach @(
            @{ Parameter = 'Name' }
            @{ Parameter = 'Version' }
        ) {
            $arguments = @{ Record = (New-Record); $Parameter = '' }

            { Convert-Record @arguments } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses a missing record' {
            { InModuleScope HeadStart { ConvertFrom-HeadStartOsvRecord -Record $null -Ecosystem 'Debian:12' -Name 'demo' -Version '1.0-2' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
