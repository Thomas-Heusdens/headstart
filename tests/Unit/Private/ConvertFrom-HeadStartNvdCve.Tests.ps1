# Tests for ConvertFrom-HeadStartNvdCve: picks one CVSS score from one CVE of an NVD answer.
# tests/Fixtures/nvd/cves.json is a real answer of the NVD CVE API; the small CVEs written in
# the tests below cover the cases the real ones do not show.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $fixturePath = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/nvd/cves.json'
    $answer = Get-Content -LiteralPath $fixturePath -Raw | ConvertFrom-Json -AsHashtable -NoEnumerate
    $script:fixtureCves = @{}
    foreach ($vulnerability in $answer['vulnerabilities']) {
        $script:fixtureCves[$vulnerability['cve']['id']] = $vulnerability['cve']
    }
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-HeadStartNvdCve' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs ConvertFrom-HeadStartNvdCve inside the module.
        .DESCRIPTION
            Returns everything the function wrote: the result, and any error or warning, taken
            from the streams with 2>&1 and 3>&1.
        .PARAMETER Cve
            The cve object of an NVD answer, as a hashtable.
        .EXAMPLE
            Convert-Cve -Cve $script:fixtureCves['CVE-2023-4911']
            Picks the score of CVE-2023-4911.
        #>
        function script:Convert-Cve {
            param([hashtable]$Cve)
            InModuleScope HeadStart -Parameters @{ Cve = $Cve } {
                param($Cve)
                ConvertFrom-HeadStartNvdCve -Cve $Cve 2>&1 3>&1
            }
        }

        <#
        .SYNOPSIS
            Test helper: builds a small NVD CVE with the given metrics.
        .DESCRIPTION
            Returns a hashtable read from JSON, like a cve object in a real NVD answer.
        .PARAMETER MetricsJson
            The JSON text of the metrics object, or of another value in its place.
        .PARAMETER Id
            The CVE ID.
        .EXAMPLE
            New-Cve -MetricsJson '{}'
            Returns CVE-2024-12345 without scores.
        #>
        function script:New-Cve {
            param(
                [string]$MetricsJson = '{}',
                [string]$Id = 'CVE-2024-12345'
            )
            ('{{"id":"{0}","vulnStatus":"Analyzed","metrics":{1}}}' -f $Id, $MetricsJson) | ConvertFrom-Json -AsHashtable -NoEnumerate
        }

        <#
        .SYNOPSIS
            Test helper: the JSON text of one metric entry.
        .DESCRIPTION
            Returns one entry of a metric list (such as cvssMetricV31) with a source type, a CVSS version and a
            base score (given as JSON text, so a number, a string or null can be written).
        .PARAMETER Type
            Primary or Secondary (or another text).
        .PARAMETER Version
            The version in cvssData.
        .PARAMETER Score
            The base score as JSON text.
        .EXAMPLE
            New-Metric -Type 'Primary' -Version '3.1' -Score '7.5'
            Returns the JSON of a Primary v3.1 entry with score 7.5.
        #>
        function script:New-Metric {
            param(
                [string]$Type,
                [string]$Version,
                [string]$Score
            )
            '{{"source":"cna@example.test","type":"{0}","cvssData":{{"version":"{1}","baseScore":{2}}}}}' -f $Type, $Version, $Score
        }
    }

    Context 'real NVD answer' {
        It 'returns a hashtable with the ID of the CVE' {
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2023-4911']

            $result | Should -BeOfType [hashtable]
            $result.Id | Should -BeExactly 'CVE-2023-4911'
        }

        It 'takes the Primary v3.1 score when Primary and Secondary give one' {
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2023-4911']

            $result.Cvss | Should -Be 7.8
            $result.Cvss | Should -BeOfType [double]
            $result.CvssVersion | Should -BeExactly '3.1'
            $result.CvssSource | Should -BeExactly 'Primary'
            $result.PrimaryCvss | Should -BeNullOrEmpty
            $result.PrimaryCvssVersion | Should -BeNullOrEmpty
        }

        It 'takes the newest version first, also from a Secondary source, and gives the Primary score of an older version too' {
            # v3.1 Secondary 4.6, v3.0 Primary 6.5, v2 Primary 2.1.
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2016-2781']

            $result.Cvss | Should -Be 4.6
            $result.CvssVersion | Should -BeExactly '3.1'
            $result.CvssSource | Should -BeExactly 'Secondary'
            $result.PrimaryCvss | Should -Be 6.5
            $result.PrimaryCvss | Should -BeOfType [double]
            $result.PrimaryCvssVersion | Should -BeExactly '3.0'
        }

        It 'takes a v2 score when it is the only one' {
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2010-4756']

            $result.Cvss | Should -Be 4.0
            $result.Cvss | Should -BeOfType [double]
            $result.CvssVersion | Should -BeExactly '2.0'
            $result.CvssSource | Should -BeExactly 'Primary'
        }

        It 'takes a v4.0 score when it is the only one' {
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2026-63499']

            $result.Cvss | Should -Be 6.9
            $result.CvssVersion | Should -BeExactly '4.0'
            $result.CvssSource | Should -BeExactly 'Secondary'
            $result.PrimaryCvss | Should -BeNullOrEmpty
        }

        It 'takes a Secondary score when no source is Primary, without a Primary score' {
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2023-53781']

            $result.Cvss | Should -Be 7.8
            $result.CvssSource | Should -BeExactly 'Secondary'
            $result.PrimaryCvss | Should -BeNullOrEmpty
            $result.PrimaryCvssVersion | Should -BeNullOrEmpty
        }

        It 'takes the Primary score when one Primary and two Secondary scores differ' {
            # v3.1: Primary 7.0, Secondary 7.0 and 7.1.
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2023-1989']

            $result.Cvss | Should -Be 7.0
            $result.CvssSource | Should -BeExactly 'Primary'
        }

        It 'returns no score for a CVE the NVD has not scored, never 0' {
            $result = Convert-Cve -Cve $script:fixtureCves['CVE-2023-53777']

            $result.Id | Should -BeExactly 'CVE-2023-53777'
            $result.Cvss | Should -BeNullOrEmpty
            $result.CvssVersion | Should -BeNullOrEmpty
            $result.CvssSource | Should -BeNullOrEmpty
            $result.PrimaryCvss | Should -BeNullOrEmpty
            $result.PrimaryCvssVersion | Should -BeNullOrEmpty
        }

        It 'reads every CVE of the real answer without an error' {
            foreach ($cve in $script:fixtureCves.Values) {
                $output = @(Convert-Cve -Cve $cve)
                $output | Should -HaveCount 1
                $output[0] | Should -BeOfType [hashtable]
            }
        }
    }

    Context 'choosing between scores' {
        It 'takes the highest score when two sources of the same type score the same version' {
            $metrics = '{{"cvssMetricV31":[{0},{1}]}}' -f (New-Metric 'Secondary' '3.1' '7.0'), (New-Metric 'Secondary' '3.1' '7.1')
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 7.1
        }

        It 'takes the highest score whatever the order of the entries' {
            $metrics = '{{"cvssMetricV31":[{0},{1}]}}' -f (New-Metric 'Primary' '3.1' '9.8'), (New-Metric 'Primary' '3.1' '5.0')
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 9.8
            $result.CvssSource | Should -BeExactly 'Primary'
        }

        It 'takes Primary before a higher Secondary score in the same version' {
            $metrics = '{{"cvssMetricV31":[{0},{1}]}}' -f (New-Metric 'Secondary' '3.1' '9.0'), (New-Metric 'Primary' '3.1' '5.0')
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 5.0
            $result.CvssSource | Should -BeExactly 'Primary'
        }

        It 'takes <Expected> when the CVE has <Name>' -ForEach @(
            @{ Name = 'v3.0 and v4.0'; Keys = @('cvssMetricV30', 'cvssMetricV40'); Versions = @('3.0', '4.0'); Expected = '3.0' }
            @{ Name = 'v4.0 and v2'; Keys = @('cvssMetricV40', 'cvssMetricV2'); Versions = @('4.0', '2.0'); Expected = '4.0' }
            @{ Name = 'v3.1 and v4.0'; Keys = @('cvssMetricV40', 'cvssMetricV31'); Versions = @('4.0', '3.1'); Expected = '3.1' }
        ) {
            $parts = for ($i = 0; $i -lt 2; $i++) {
                '"{0}":[{1}]' -f $Keys[$i], (New-Metric 'Primary' $Versions[$i] '5.0')
            }
            $result = Convert-Cve -Cve (New-Cve -MetricsJson ('{' + ($parts -join ',') + '}'))

            $result.CvssVersion | Should -BeExactly $Expected
        }

        It 'gives the Primary score of the first older version that has one, the highest there' {
            # Chosen: v3.1 Secondary. v3.0 has no Primary, v4.0 has two, v2 has a higher one.
            $entries = @(
                New-Metric 'Secondary' '3.1' '4.0'
                New-Metric 'Secondary' '3.0' '8.0'
                New-Metric 'Primary' '4.0' '5.5'
                New-Metric 'Primary' '4.0' '6.0'
                New-Metric 'Primary' '2.0' '9.0'
            )
            $metrics = '{{"cvssMetricV31":[{0}],"cvssMetricV30":[{1}],"cvssMetricV40":[{2},{3}],"cvssMetricV2":[{4}]}}' -f $entries
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 4.0
            $result.CvssSource | Should -BeExactly 'Secondary'
            $result.PrimaryCvss | Should -Be 6.0
            $result.PrimaryCvssVersion | Should -BeExactly '4.0'
        }

        It 'reads a whole-number score as a double' {
            $metrics = '{{"cvssMetricV31":[{0}]}}' -f (New-Metric 'Primary' '3.1' '5')
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 5.0
            $result.Cvss | Should -BeOfType [double]
        }

        It 'accepts the scores 0 and 10' -ForEach @(
            @{ Score = '0.0'; Expected = 0.0 }
            @{ Score = '10.0'; Expected = 10.0 }
        ) {
            $metrics = '{{"cvssMetricV31":[{0}]}}' -f (New-Metric 'Primary' '3.1' $Score)
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be $Expected
        }
    }

    Context 'data not in the documented form' {
        It 'skips an entry with <Name> and takes the next valid one' -ForEach @(
            @{ Name = 'a score as text'; Entry = '{"type":"Primary","cvssData":{"version":"3.1","baseScore":"9.9"}}' }
            @{ Name = 'a score above 10'; Entry = '{"type":"Primary","cvssData":{"version":"3.1","baseScore":11.0}}' }
            @{ Name = 'a negative score'; Entry = '{"type":"Primary","cvssData":{"version":"3.1","baseScore":-1.0}}' }
            @{ Name = 'no score'; Entry = '{"type":"Primary","cvssData":{"version":"3.1"}}' }
            @{ Name = 'a null score'; Entry = '{"type":"Primary","cvssData":{"version":"3.1","baseScore":null}}' }
            @{ Name = 'another CVSS version in cvssData'; Entry = '{"type":"Primary","cvssData":{"version":"3.0","baseScore":9.9}}' }
            @{ Name = 'no version in cvssData'; Entry = '{"type":"Primary","cvssData":{"baseScore":9.9}}' }
            @{ Name = 'an unknown source type'; Entry = '{"type":"Tertiary","cvssData":{"version":"3.1","baseScore":9.9}}' }
            @{ Name = 'a source type in lower case'; Entry = '{"type":"primary","cvssData":{"version":"3.1","baseScore":9.9}}' }
            @{ Name = 'no cvssData object'; Entry = '{"type":"Primary","cvssData":[9.9]}' }
            @{ Name = 'an entry that is not an object'; Entry = '"Primary 9.9"' }
        ) {
            $metrics = '{{"cvssMetricV31":[{0},{1}]}}' -f $Entry, (New-Metric 'Secondary' '3.1' '5.0')
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 5.0
            $result.CvssSource | Should -BeExactly 'Secondary'
        }

        It 'goes on to an older version when no entry of the newest one is valid' {
            $metrics = '{{"cvssMetricV31":[{0}],"cvssMetricV2":[{1}]}}' -f (New-Metric 'Primary' '3.1' '"9.9"'), (New-Metric 'Primary' '2.0' '4.3')
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            $result.Cvss | Should -Be 4.3
            $result.CvssVersion | Should -BeExactly '2.0'
        }

        It 'returns no score when <Name>' -ForEach @(
            @{ Name = 'metrics is empty'; Metrics = '{}' }
            @{ Name = 'metrics is not an object'; Metrics = '[]' }
            @{ Name = 'metrics is null'; Metrics = 'null' }
            @{ Name = 'a metric list is not a list'; Metrics = '{"cvssMetricV31":{"type":"Primary","cvssData":{"version":"3.1","baseScore":9.9}}}' }
            @{ Name = 'only other metrics are present'; Metrics = '{"ssvcV203":[{"source":"cna@example.test"}],"cvssMetricV5":[{"type":"Primary","cvssData":{"version":"5.0","baseScore":9.9}}]}' }
        ) {
            $result = Convert-Cve -Cve (New-Cve -MetricsJson $Metrics)

            $result.Id | Should -BeExactly 'CVE-2024-12345'
            $result.Cvss | Should -BeNullOrEmpty
            $result.CvssVersion | Should -BeNullOrEmpty
            $result.CvssSource | Should -BeNullOrEmpty
        }

        It 'returns no score when the CVE has no metrics field' {
            $cve = '{"id":"CVE-2024-12345","vulnStatus":"Received"}' | ConvertFrom-Json -AsHashtable -NoEnumerate
            $result = Convert-Cve -Cve $cve

            $result.Cvss | Should -BeNullOrEmpty
        }

        It 'writes no error or warning for data it skips' {
            $metrics = '{{"cvssMetricV31":[{0}]}}' -f (New-Metric 'Primary' '3.1' '"9.9"')
            $output = Convert-Cve -Cve (New-Cve -MetricsJson $metrics)

            @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -or $_ -is [System.Management.Automation.WarningRecord] }) | Should -HaveCount 0
        }
    }

    Context 'parameter validation' {
        It 'refuses a CVE <Name>' -ForEach @(
            @{ Name = 'without an ID'; Json = '{"metrics":{}}' }
            @{ Name = 'whose ID is not text'; Json = '{"id":2023,"metrics":{}}' }
            @{ Name = 'whose ID is not a CVE ID'; Json = '{"id":"GHSA-xxxx-yyyy-zzzz","metrics":{}}' }
            @{ Name = 'whose ID has too few digits'; Json = '{"id":"CVE-2024-123","metrics":{}}' }
            @{ Name = 'whose ID is in lower case'; Json = '{"id":"cve-2024-12345","metrics":{}}' }
            @{ Name = 'whose ID ends with a line break'; Json = '{"id":"CVE-2024-12345\n","metrics":{}}' }
        ) {
            $cve = $Json | ConvertFrom-Json -AsHashtable -NoEnumerate

            { Convert-Cve -Cve $cve } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses $null' {
            { Convert-Cve -Cve $null } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'names the problem in the message' {
            $cve = '{"id":"GHSA-xxxx-yyyy-zzzz"}' | ConvertFrom-Json -AsHashtable -NoEnumerate

            { Convert-Cve -Cve $cve } | Should -Throw -ExpectedMessage '*no valid CVE ID*'
        }
    }
}
