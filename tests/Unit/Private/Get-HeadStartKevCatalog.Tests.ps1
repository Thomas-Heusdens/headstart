# Tests for Get-HeadStartKevCatalog: downloads the CISA KEV catalog and gives the set of CVE IDs
# on it and the state of the catalog. Invoke-HeadStartApiRequest is mocked, so no network is
# used; the answer is the real catalog shortened to three entries, saved in
# tests/Fixtures/kev/known_exploited_vulnerabilities.json.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $fixturePath = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/kev/known_exploited_vulnerabilities.json'
    $script:kevAnswer = Get-Content -LiteralPath $fixturePath -Raw
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartKevCatalog' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartKevCatalog inside the module.
        .DESCRIPTION
            Returns the result, and the errors, warnings and verbose messages that left the
            function, taken from the streams with 2>&1, 3>&1 and 4>&1.
        .PARAMETER Url
            The address of the KEV catalog.
        .EXAMPLE
            Invoke-KevCatalog
            Downloads the catalog with the current mock.
        #>
        function script:Invoke-KevCatalog {
            param([string]$Url = 'https://kev.example.test/feeds/known_exploited_vulnerabilities.json')

            InModuleScope HeadStart -Parameters @{ Url = $Url } {
                param($Url)
                $settings = @{
                    CachePath           = 'TestDrive:/cache'
                    CacheMaxAgeHours    = 24
                    TimeoutSeconds      = 30
                    MaxAttempts         = 4
                    RetryDelaySeconds   = 2
                    MaxRetryWaitSeconds = 120
                }
                $records = @(Get-HeadStartKevCatalog -Url $Url @settings -Verbose 2>&1 3>&1 4>&1)
                @{
                    Output   = @($records | Where-Object { $_ -is [hashtable] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                    Verbose  = @($records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] })
                }
            }
        }

        $script:earlier = [datetime]::new(2026, 12, 9, 8, 0, 0, [System.DateTimeKind]::Utc)
        $script:now = [datetime]::new(2026, 12, 11, 8, 0, 0, [System.DateTimeKind]::Utc)
    }

    BeforeEach {
        # Every request gets the saved catalog, fresh, unless a test says otherwise.
        $script:requests = [System.Collections.Generic.List[hashtable]]::new()
        Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
            $script:requests.Add($PesterBoundParameters)
            @{ Content = $script:kevAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
        }
    }

    Context 'the request' {
        It 'sends one GET to the catalog address, without a gap, with the request settings' {
            $null = Invoke-KevCatalog

            $script:requests | Should -HaveCount 1
            $request = $script:requests[0]
            [string]$request['Uri'] | Should -BeExactly 'https://kev.example.test/feeds/known_exploited_vulnerabilities.json'
            $request['Source'] | Should -BeExactly 'KEV'
            $request['Method'] | Should -BeExactly 'Get'
            $request['MinimumIntervalMilliseconds'] | Should -Be 0
            $request['CachePath'] | Should -BeExactly 'TestDrive:/cache'
            $request['CacheMaxAgeHours'] | Should -Be 24
            $request['TimeoutSeconds'] | Should -Be 30
            $request['MaxAttempts'] | Should -Be 4
            $request['RetryDelaySeconds'] | Should -Be 2
            $request['MaxRetryWaitSeconds'] | Should -Be 120
        }

        It 'sends no headers and no body' {
            $null = Invoke-KevCatalog

            $script:requests[0].ContainsKey('Headers') | Should -BeFalse
            $script:requests[0].ContainsKey('Body') | Should -BeFalse
        }
    }

    Context 'the real catalog' {
        It 'returns one hashtable with CveIds and Source' {
            $result = Invoke-KevCatalog

            $result.Output | Should -HaveCount 1
            @($result.Output[0].Keys | Sort-Object) | Should -Be @('CveIds', 'Source')
        }

        It 'returns the CVE IDs of the catalog as a set' {
            $result = Invoke-KevCatalog

            $ids = $result.Output[0].CveIds
            $ids.GetType().FullName | Should -BeLike 'System.Collections.Generic.HashSet``1*System.String*'
            $ids.Count | Should -Be 3
            $ids.Contains('CVE-2023-4911') | Should -BeTrue
            $ids.Contains('CVE-2022-0492') | Should -BeTrue
            $ids.Contains('CVE-2026-136858') | Should -BeTrue
            $ids.Contains('CVE-2016-2781') | Should -BeFalse
        }

        It 'compares CVE IDs exactly, letter case included' {
            $result = Invoke-KevCatalog

            $result.Output[0].CveIds.Contains('cve-2023-4911') | Should -BeFalse
        }

        It 'returns a Fresh KEV source with the time of the answer' {
            $result = Invoke-KevCatalog

            $source = $result.Output[0].Source
            $source.PSObject.TypeNames[0] | Should -BeExactly 'HeadStart.Source'
            $source.Name | Should -BeExactly 'KEV'
            $source.Status | Should -BeExactly 'Fresh'
            $source.RetrievedAt.UtcDateTime | Should -Be $script:now
            $source.Reason | Should -BeNullOrEmpty
        }

        It 'says in a verbose message how many CVEs the catalog lists' {
            $result = Invoke-KevCatalog

            $result.Verbose.Message | Should -Contain 'The CISA KEV catalog lists 3 CVE(s).'
        }

        It 'writes no warning or error' {
            $result = Invoke-KevCatalog

            $result.Warnings | Should -HaveCount 0
            $result.Errors | Should -HaveCount 0
        }

        It 'keeps each CVE once when the catalog lists it twice' {
            $script:twice = '{"vulnerabilities":[{"cveID":"CVE-2023-4911"},{"cveID":"CVE-2023-4911"}]}'
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:twice; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-KevCatalog

            $result.Output[0].CveIds.Count | Should -Be 1
        }

        It 'reads a large catalog of 20,000 entries' {
            $entries = foreach ($number in 1..20000) {
                '{{"cveID":"CVE-2026-{0}"}}' -f (100000 + $number)
            }
            $script:large = '{"count":20000,"vulnerabilities":[' + ($entries -join ',') + ']}'
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:large; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-KevCatalog

            $result.Output[0].CveIds.Count | Should -Be 20000
            $result.Output[0].CveIds.Contains('CVE-2026-120000') | Should -BeTrue
        }

        It 'returns an empty set for a catalog without entries' {
            $script:empty = '{"count":0,"vulnerabilities":[]}'
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:empty; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-KevCatalog

            $result.Output[0].CveIds.Count | Should -Be 0
            $result.Output[0].Source.Status | Should -BeExactly 'Fresh'
        }
    }

    Context 'a saved catalog' {
        It 'marks the source Stale with the time of the saved copy when the catalog could not be reached' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:kevAnswer; Status = 'Stale'; RetrievedAt = $script:earlier; FromCache = $true }
            }

            $result = Invoke-KevCatalog

            $result.Output[0].CveIds.Count | Should -Be 3
            $source = $result.Output[0].Source
            $source.Status | Should -BeExactly 'Stale'
            $source.RetrievedAt.UtcDateTime | Should -Be $script:earlier
            $source.Reason | Should -BeLike '*KEV catalog could not be reached*older saved copy*'
        }
    }

    Context 'failures' {
        It 'returns no CVE IDs, an Unavailable source and one warning when the download fails' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The request to https://kev.example.test timed out after 4 attempt(s).' -ErrorId 'HeadStartHttpTimedOut'
            }

            $result = Invoke-KevCatalog

            $result.Output | Should -HaveCount 1
            # $null (not known), never an empty set, which would mean "no CVE is on KEV".
            $null -eq $result.Output[0].CveIds | Should -BeTrue
            $source = $result.Output[0].Source
            $source.Name | Should -BeExactly 'KEV'
            $source.Status | Should -BeExactly 'Unavailable'
            $source.RetrievedAt | Should -BeNullOrEmpty
            $source.Reason | Should -BeExactly 'The CISA KEV catalog could not be downloaded: The request to https://kev.example.test timed out after 4 attempt(s).'
            $result.Warnings | Should -HaveCount 1
            $result.Warnings[0].Message | Should -BeLike 'The CISA KEV catalog could not be downloaded: *timed out*KEV is not checked for any CVE.'
            $result.Errors | Should -HaveCount 0
        }

        It 'returns no CVE IDs, an Unavailable source and one warning for a catalog <Name>' -ForEach @(
            @{ Name = 'that is not JSON'; Content = '<html>Access Denied</html>' }
            @{ Name = 'that is a JSON list'; Content = '[{"cveID":"CVE-2023-4911"}]' }
            @{ Name = 'without a vulnerabilities list'; Content = '{"count":0}' }
            @{ Name = 'whose vulnerabilities is not a list'; Content = '{"vulnerabilities":{"cveID":"CVE-2023-4911"}}' }
            @{ Name = 'with an entry that is not an object'; Content = '{"vulnerabilities":["CVE-2023-4911"]}' }
            @{ Name = 'with an entry without a cveID'; Content = '{"vulnerabilities":[{"cveID":"CVE-2023-4911"},{"product":"GNU C Library"}]}' }
            @{ Name = 'with a cveID that is not text'; Content = '{"vulnerabilities":[{"cveID":20234911}]}' }
            @{ Name = 'with a cveID that is not a CVE ID'; Content = '{"vulnerabilities":[{"cveID":"CVE-2023-4911 "}]}' }
            @{ Name = 'with a cveID in lower case'; Content = '{"vulnerabilities":[{"cveID":"cve-2023-4911"}]}' }
        ) {
            $script:badAnswer = $Content
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:badAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-KevCatalog

            $null -eq $result.Output[0].CveIds | Should -BeTrue
            $source = $result.Output[0].Source
            $source.Status | Should -BeExactly 'Unavailable'
            $source.Reason | Should -BeExactly 'The CISA KEV catalog could not be read: it is not in the form CISA documents.'
            $result.Warnings | Should -HaveCount 1
            $result.Warnings[0].Message | Should -BeExactly 'The CISA KEV catalog could not be read: it is not in the form CISA documents. KEV is not checked for any CVE.'
            $result.Errors | Should -HaveCount 0
        }

        It 'uses the catalog and passes on a cache error written with it' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The cache file could not be written.' -ErrorId 'HeadStartCacheWriteFailed'
                @{ Content = $script:kevAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-KevCatalog

            $result.Output[0].CveIds.Count | Should -Be 3
            $result.Errors | Should -HaveCount 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCacheWriteFailed*'
            $result.Warnings | Should -HaveCount 0
        }
    }

    Context 'parameter validation' {
        It 'refuses the address <Value>, which is not an absolute https address' -ForEach @(
            @{ Value = 'http://kev.example.test/feeds/known_exploited_vulnerabilities.json' }
            @{ Value = 'kev.example.test/feeds/known_exploited_vulnerabilities.json' }
        ) {
            { Invoke-KevCatalog -Url $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
