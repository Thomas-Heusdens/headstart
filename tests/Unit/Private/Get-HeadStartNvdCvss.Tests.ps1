# Tests for Get-HeadStartNvdCvss: asks the NVD for the CVSS score of each CVE, in batches, and
# gives the state of the NVD. Invoke-HeadStartApiRequest is mocked, so no network is used; the
# answer is a real NVD answer saved in tests/Fixtures/nvd/cves.json.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $fixturePath = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/nvd/cves.json'
    $script:nvdAnswer = Get-Content -LiteralPath $fixturePath -Raw
    # The eight IDs of the saved answer; CVE-2099-999999 is not known to the NVD.
    $script:fixtureIds = @(
        'CVE-2023-4911', 'CVE-2016-2781', 'CVE-2010-4756', 'CVE-2023-53777',
        'CVE-2023-53781', 'CVE-2023-1989', 'CVE-2026-63499', 'CVE-2099-999999'
    )
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartNvdCvss' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartNvdCvss inside the module.
        .DESCRIPTION
            Returns the result, and the errors, warnings and verbose messages that left the
            function, taken from the streams with 2>&1, 3>&1 and 4>&1.
        .PARAMETER CveId
            The CVE IDs to look up.
        .PARAMETER BatchSize
            Most CVE IDs per request.
        .PARAMETER ApiUrl
            The NVD API address.
        .PARAMETER ApiKey
            The NVD API key, or $null for none.
        .EXAMPLE
            Invoke-NvdCvss -CveId 'CVE-2023-4911'
            Asks the NVD about one CVE with the current mock.
        #>
        function script:Invoke-NvdCvss {
            param(
                [AllowEmptyCollection()][string[]]$CveId,
                [int]$BatchSize = 100,
                [string]$ApiUrl = 'https://nvd.example.test',
                [securestring]$ApiKey = $null
            )

            $arguments = @{ CveId = $CveId; BatchSize = $BatchSize; ApiUrl = $ApiUrl; ApiKey = $ApiKey }
            InModuleScope HeadStart -Parameters $arguments {
                param($CveId, $BatchSize, $ApiUrl, $ApiKey)
                $settings = @{
                    MinimumIntervalMilliseconds = 6000
                    CachePath                   = 'TestDrive:/cache'
                    CacheMaxAgeHours            = 24
                    TimeoutSeconds              = 30
                    MaxAttempts                 = 4
                    RetryDelaySeconds           = 2
                    MaxRetryWaitSeconds         = 120
                }
                if ($null -ne $ApiKey) {
                    $settings['ApiKey'] = $ApiKey
                }
                $records = @(Get-HeadStartNvdCvss -CveId $CveId -ApiUrl $ApiUrl -BatchSize $BatchSize @settings -Verbose 2>&1 3>&1 4>&1)
                @{
                    Output   = @($records | Where-Object { $_ -is [hashtable] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                    Verbose  = @($records | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] })
                }
            }
        }

        <#
        .SYNOPSIS
            Test helper: the CVE IDs in the address of a request, in order.
        .DESCRIPTION
            Reads the value of cveIds from the query of the address.
        .PARAMETER Uri
            The address of the request.
        .EXAMPLE
            Get-RequestedId -Uri 'https://nvd.example.test/rest/json/cves/2.0?cveIds=CVE-2023-4911'
            Returns CVE-2023-4911.
        #>
        function script:Get-RequestedId {
            param([string]$Uri)
            ([regex]::Match($Uri, 'cveIds=([^&]*)').Groups[1].Value) -split ','
        }

        $script:earlier = [datetime]::new(2026, 12, 9, 8, 0, 0, [System.DateTimeKind]::Utc)
        $script:now = [datetime]::new(2026, 12, 11, 8, 0, 0, [System.DateTimeKind]::Utc)
        # A test key, never a real one.
        $script:keyText = 'test-key-0000-1111-2222'
        $script:apiKey = [System.Net.NetworkCredential]::new('', $script:keyText).SecurePassword
    }

    BeforeEach {
        # Every request gets the saved answer, fresh, unless a test says otherwise.
        $script:requests = [System.Collections.Generic.List[hashtable]]::new()
        Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
            $script:requests.Add(@{ Uri = [string]$Uri; Headers = $PesterBoundParameters['Headers'] })
            @{ Content = $script:nvdAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
        }
        # Every state of the progress bar as text, with the number of requests sent before it.
        $script:progress = [System.Collections.Generic.List[string]]::new()
        Mock Write-Progress -ModuleName HeadStart {
            $state = if ($PesterBoundParameters.ContainsKey('Completed')) { 'closed' } else { "$Status, $PercentComplete%" }
            $script:progress.Add("$Activity | $state | requests: $($script:requests.Count)")
        }
    }

    Context 'the progress bar' {
        It 'shows how many CVEs are looked up, before the first request and after each one, and closes' {
            $ids = foreach ($number in 1..5) {
                'CVE-2024-{0:d5}' -f $number
            }

            $null = Invoke-NvdCvss -CveId $ids -BatchSize 2

            $script:progress | Should -Be @(
                'Looking up CVSS scores in the NVD | 0 of 5 CVE(s) looked up, 0% | requests: 0'
                'Looking up CVSS scores in the NVD | 2 of 5 CVE(s) looked up, 40% | requests: 1'
                'Looking up CVSS scores in the NVD | 4 of 5 CVE(s) looked up, 80% | requests: 2'
                'Looking up CVSS scores in the NVD | 5 of 5 CVE(s) looked up, 100% | requests: 3'
                'Looking up CVSS scores in the NVD | closed | requests: 3'
            )
        }

        It 'counts a CVE that is given twice once' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911', 'CVE-2023-4911'

            $script:progress[0] | Should -BeLike '*0 of 1 CVE(s) looked up*'
        }

        It 'moves on after a request that fails, and closes' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $script:requests.Add(@{ Uri = [string]$Uri })
                Write-Error -Message 'The request to https://nvd.example.test/rest/json/cves/2.0 failed with HTTP 404.' -ErrorId 'HeadStartHttpRequestFailed'
            }

            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911', 'CVE-2016-2781' -BatchSize 1

            $script:progress | Should -Be @(
                'Looking up CVSS scores in the NVD | 0 of 2 CVE(s) looked up, 0% | requests: 0'
                'Looking up CVSS scores in the NVD | 1 of 2 CVE(s) looked up, 50% | requests: 1'
                'Looking up CVSS scores in the NVD | 2 of 2 CVE(s) looked up, 100% | requests: 2'
                'Looking up CVSS scores in the NVD | closed | requests: 2'
            )
        }

        It 'shows no progress bar without CVE IDs' {
            $null = Invoke-NvdCvss -CveId @()

            $script:progress | Should -HaveCount 0
        }
    }

    Context 'the request' {
        It 'sends one GET to the CVE address of the NVD, with the gap and the request settings' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911'

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Source -eq 'NVD' -and $Method -eq 'Get' -and
                [string]$Uri -eq 'https://nvd.example.test/rest/json/cves/2.0?cveIds=CVE-2023-4911' -and
                $MinimumIntervalMilliseconds -eq 6000 -and $CachePath -eq 'TestDrive:/cache' -and $CacheMaxAgeHours -eq 24 -and
                $TimeoutSeconds -eq 30 -and $MaxAttempts -eq 4 -and $RetryDelaySeconds -eq 2 -and $MaxRetryWaitSeconds -eq 120
            }
        }

        It 'asks for each CVE once, sorted in ordinal order and separated by commas' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911', 'CVE-2016-2781', 'CVE-2023-4911', 'CVE-2010-4756'

            $script:requests.Count | Should -Be 1
            $script:requests[0].Uri | Should -BeExactly 'https://nvd.example.test/rest/json/cves/2.0?cveIds=CVE-2010-4756,CVE-2016-2781,CVE-2023-4911'
        }

        It 'sorts the IDs as text, so the same IDs always give the same request' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-53777', 'CVE-2023-4911', 'CVE-2023-1989'

            Get-RequestedId -Uri $script:requests[0].Uri | Should -Be @('CVE-2023-1989', 'CVE-2023-4911', 'CVE-2023-53777')
        }

        It 'splits the IDs into requests of at most BatchSize IDs' {
            $ids = foreach ($number in 1..5) {
                'CVE-2024-{0:d5}' -f $number
            }

            $result = Invoke-NvdCvss -CveId $ids -BatchSize 2

            @($script:requests | ForEach-Object { @(Get-RequestedId -Uri $_.Uri).Count }) | Should -Be @(2, 2, 1)
            $result.Output[0].Scores.Count | Should -Be 5
        }

        It 'adds the CVE path to an address with a path of its own' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911' -ApiUrl 'https://nvd.example.test/mirror/'

            $script:requests[0].Uri | Should -BeExactly 'https://nvd.example.test/mirror/rest/json/cves/2.0?cveIds=CVE-2023-4911'
        }

        It 'sends no API key header without a key' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911'

            $headers = $script:requests[0].Headers
            if ($null -ne $headers) {
                $headers.ContainsKey('apiKey') | Should -BeFalse
            }
        }

        It 'sends the key in the apiKey header' {
            $null = Invoke-NvdCvss -CveId 'CVE-2023-4911' -ApiKey $script:apiKey

            $script:requests[0].Headers['apiKey'] | Should -BeExactly $script:keyText
        }

        It 'never shows the key in a warning, an error or a verbose message' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The request to https://nvd.example.test/rest/json/cves/2.0 timed out after 4 attempt(s).' -ErrorId 'HeadStartHttpTimedOut'
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911' -ApiKey $script:apiKey

            $messages = @($result.Errors + $result.Warnings + $result.Verbose | ForEach-Object { "$_" })
            $messages.Count | Should -BeGreaterThan 0
            $messages | Where-Object { $_ -like "*$($script:keyText)*" } | Should -BeNullOrEmpty
            $result.Output[0].Scores['CVE-2023-4911'].Reason | Should -Not -BeLike "*$($script:keyText)*"
        }

        It 'sends no request and returns no source for no IDs' {
            $result = Invoke-NvdCvss -CveId @()

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 0 -Exactly
            $result.Output[0].Scores.Count | Should -Be 0
            $result.Output[0].Source | Should -BeNullOrEmpty
        }
    }

    Context 'a real answer' {
        BeforeEach {
            $script:result = Invoke-NvdCvss -CveId $script:fixtureIds
        }

        It 'returns one hashtable with Scores and Source' {
            $script:result.Output | Should -HaveCount 1
            $script:result.Output[0].Keys | Sort-Object | Should -Be @('Scores', 'Source')
        }

        It 'returns a Dictionary from each CVE ID to its result' {
            $scores = $script:result.Output[0].Scores

            , $scores | Should -BeOfType ([System.Collections.Generic.Dictionary[string, hashtable]])
            $scores.Count | Should -Be 8
            foreach ($id in $script:fixtureIds) {
                $scores[$id].Id | Should -BeExactly $id
            }
        }

        It 'compares CVE IDs exactly, letter case included' {
            $script:result.Output[0].Scores.ContainsKey('cve-2023-4911') | Should -BeFalse
        }

        It 'gives a scored CVE its score, version, source type, status and time' {
            $entry = $script:result.Output[0].Scores['CVE-2023-4911']

            $entry.Status | Should -BeExactly 'Fresh'
            $entry.RetrievedAt | Should -Be $script:now
            $entry.Cvss | Should -Be 7.8
            $entry.CvssVersion | Should -BeExactly '3.1'
            $entry.CvssSource | Should -BeExactly 'Primary'
            $entry.PrimaryCvss | Should -BeNullOrEmpty
            $entry.Reason | Should -BeNullOrEmpty
        }

        It 'gives a Secondary score with the Primary score of an older version' {
            $entry = $script:result.Output[0].Scores['CVE-2016-2781']

            $entry.Cvss | Should -Be 4.6
            $entry.CvssSource | Should -BeExactly 'Secondary'
            $entry.PrimaryCvss | Should -Be 6.5
            $entry.PrimaryCvssVersion | Should -BeExactly '3.0'
        }

        It 'gives a CVE the NVD has not scored no score, with status Fresh' {
            $entry = $script:result.Output[0].Scores['CVE-2023-53777']

            $entry.Status | Should -BeExactly 'Fresh'
            $entry.Cvss | Should -BeNullOrEmpty
            $entry.CvssVersion | Should -BeNullOrEmpty
            $entry.Reason | Should -BeNullOrEmpty
        }

        It 'gives a CVE the NVD does not know no score, with status Fresh, because the NVD answered' {
            $entry = $script:result.Output[0].Scores['CVE-2099-999999']

            $entry.Status | Should -BeExactly 'Fresh'
            $entry.RetrievedAt | Should -Be $script:now
            $entry.Cvss | Should -BeNullOrEmpty
            $entry.Reason | Should -BeNullOrEmpty
        }

        It 'returns a Fresh NVD source with the time of the answer' {
            $source = $script:result.Output[0].Source

            $source.PSObject.TypeNames | Should -Contain 'HeadStart.Source'
            $source.Name | Should -BeExactly 'NVD'
            $source.Status | Should -BeExactly 'Fresh'
            $source.RetrievedAt.UtcDateTime | Should -Be $script:now
            $source.Reason | Should -BeNullOrEmpty
        }

        It 'writes no warning or error' {
            $script:result.Warnings | Should -HaveCount 0
            $script:result.Errors | Should -HaveCount 0
        }
    }

    Context 'saved answers' {
        It 'marks the CVEs and the source Stale when an older saved answer was used' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:nvdAnswer; Status = 'Stale'; RetrievedAt = $script:earlier; FromCache = $true }
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911'

            $entry = $result.Output[0].Scores['CVE-2023-4911']
            $entry.Status | Should -BeExactly 'Stale'
            $entry.RetrievedAt | Should -Be $script:earlier
            $entry.Cvss | Should -Be 7.8
            $source = $result.Output[0].Source
            $source.Status | Should -BeExactly 'Stale'
            $source.RetrievedAt.UtcDateTime | Should -Be $script:earlier
            $source.Reason | Should -BeLike '*NVD could not be reached*'
        }

        It 'gives the source the time of the oldest answer used' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $script:requests.Add(@{ Uri = [string]$Uri })
                $time = if ($script:requests.Count -eq 2) { $script:earlier } else { $script:now }
                @{ Content = $script:nvdAnswer; Status = 'Fresh'; RetrievedAt = $time; FromCache = $true }
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911', 'CVE-2016-2781', 'CVE-2010-4756' -BatchSize 1

            $result.Output[0].Source.Status | Should -BeExactly 'Fresh'
            $result.Output[0].Source.RetrievedAt.UtcDateTime | Should -Be $script:earlier
        }
    }

    Context 'failures' {
        It 'fails the CVEs of a request that fails, with the reason and one warning, and asks the other requests' {
            # The second of three requests fails.
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $script:requests.Add(@{ Uri = [string]$Uri })
                if ($script:requests.Count -eq 2) {
                    Write-Error -Message 'The request to https://nvd.example.test/rest/json/cves/2.0 timed out after 4 attempt(s).' -ErrorId 'HeadStartHttpTimedOut'
                    return
                }
                @{ Content = $script:nvdAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2010-4756', 'CVE-2016-2781', 'CVE-2023-4911' -BatchSize 1

            $script:requests.Count | Should -Be 3
            $scores = $result.Output[0].Scores
            $scores['CVE-2010-4756'].Status | Should -BeExactly 'Fresh'
            $scores['CVE-2010-4756'].Cvss | Should -Be 4.0
            $scores['CVE-2016-2781'].Status | Should -BeExactly 'Failed'
            $scores['CVE-2016-2781'].Cvss | Should -BeNullOrEmpty
            $scores['CVE-2016-2781'].RetrievedAt | Should -BeNullOrEmpty
            $scores['CVE-2016-2781'].Reason | Should -BeLike 'The NVD could not be asked: *timed out after 4 attempt(s).'
            $scores['CVE-2023-4911'].Cvss | Should -Be 7.8
            $result.Warnings | Should -HaveCount 1
            "$($result.Warnings[0])" | Should -BeLike '*NVD could not be asked about 1 CVE(s)*timed out*They are not scored.'
            $result.Errors | Should -HaveCount 0
            $result.Output[0].Source.Status | Should -BeExactly 'Fresh'
        }

        It 'returns an Unavailable source with the reason when no request got an answer' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The request to https://nvd.example.test/rest/json/cves/2.0 failed with HTTP 404.' -ErrorId 'HeadStartHttpRequestFailed'
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911', 'CVE-2016-2781' -BatchSize 1

            $source = $result.Output[0].Source
            $source.Name | Should -BeExactly 'NVD'
            $source.Status | Should -BeExactly 'Unavailable'
            $source.RetrievedAt | Should -BeNullOrEmpty
            $source.Reason | Should -BeLike 'No CVE could be looked up in the NVD: *HTTP 404.'
            $result.Output[0].Scores['CVE-2023-4911'].Status | Should -BeExactly 'Failed'
            $result.Warnings | Should -HaveCount 2
        }

        It 'fails every CVE of an answer <Name>, with one warning' -ForEach @(
            @{ Name = 'that is not JSON'; Content = 'Service Unavailable' }
            @{ Name = 'that is a JSON list'; Content = '[{"vulnerabilities":[]}]' }
            @{ Name = 'without a vulnerabilities list'; Content = '{"totalResults":0}' }
            @{ Name = 'whose vulnerabilities is not a list'; Content = '{"vulnerabilities":{"cve":{"id":"CVE-2023-4911"}}}' }
            @{ Name = 'with an entry that is not an object'; Content = '{"vulnerabilities":["CVE-2023-4911"]}' }
            @{ Name = 'with an entry without a cve object'; Content = '{"vulnerabilities":[{"id":"CVE-2023-4911"}]}' }
            @{ Name = 'with a CVE without a valid ID'; Content = '{"vulnerabilities":[{"cve":{"id":"CVE-2023-4911 "}}]}' }
            @{ Name = 'with only part of the result'; Content = '{"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2023-4911"}}]}' }
        ) {
            $script:badAnswer = $Content
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:badAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911', 'CVE-2016-2781'

            foreach ($id in 'CVE-2023-4911', 'CVE-2016-2781') {
                $result.Output[0].Scores[$id].Status | Should -BeExactly 'Failed'
                $result.Output[0].Scores[$id].Cvss | Should -BeNullOrEmpty
                $result.Output[0].Scores[$id].Reason | Should -BeExactly 'The answer of the NVD could not be read: it is not in the form the NVD API documents.'
            }
            $result.Warnings | Should -HaveCount 1
            "$($result.Warnings[0])" | Should -BeLike '*2 CVE(s) are not scored.'
            $result.Output[0].Source.Status | Should -BeExactly 'Unavailable'
        }

        It 'ignores a CVE in the answer that was not asked for' {
            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911'

            $result.Output[0].Scores.Keys | Should -Be @('CVE-2023-4911')
        }

        It 'uses the answer and passes on a cache error written with it' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The cache file could not be written.' -ErrorId 'HeadStartCacheWriteFailed'
                @{ Content = $script:nvdAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-NvdCvss -CveId 'CVE-2023-4911'

            $result.Output[0].Scores['CVE-2023-4911'].Cvss | Should -Be 7.8
            $result.Errors | Should -HaveCount 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCacheWriteFailed*'
            $result.Warnings | Should -HaveCount 0
        }
    }

    Context 'parameter validation' {
        It 'refuses the CVE ID <Value>' -ForEach @(
            @{ Value = 'GHSA-xxxx-yyyy-zzzz' }
            @{ Value = 'CVE-2024-123' }
            @{ Value = 'cve-2024-12345' }
            @{ Value = 'CVE-2024-12345,CVE-2024-12346' }
            @{ Value = 'CVE-2024-12345&noRejected' }
            @{ Value = '' }
        ) {
            { Invoke-NvdCvss -CveId @($Value) } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses a batch size of <Value>' -ForEach @(
            @{ Value = 0 }
            @{ Value = 101 }
        ) {
            { Invoke-NvdCvss -CveId 'CVE-2023-4911' -BatchSize $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses the address <Value>, which is not an absolute https address' -ForEach @(
            @{ Value = 'http://nvd.example.test' }
            @{ Value = 'nvd.example.test' }
        ) {
            { Invoke-NvdCvss -CveId 'CVE-2023-4911' -ApiUrl $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
