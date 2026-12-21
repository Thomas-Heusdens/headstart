<#
.SYNOPSIS
    Asks the NVD for the CVSS score of each CVE, in batches, and gives the state of the NVD.
.DESCRIPTION
    Sends the CVE IDs to the CVE API of the NVD: each ID once, sorted in ordinal order, at most
    BatchSize IDs per request (the NVD accepts at most 100). The same IDs therefore always give
    the same requests, so the cache can answer them. Every request goes through
    Invoke-HeadStartApiRequest, so it uses the cache, the gap between NVD requests, the time
    limit and the retries, and an older saved answer when the NVD cannot be reached.

    With an API key, the key goes in the apiKey header. It is only turned into text for that
    header, and never appears in a message. The cache never holds headers.

    ConvertFrom-HeadStartNvdCve picks the score of each CVE in an answer. A CVE that is in no
    answer has no score: the NVD does not know it. The result is one hashtable with:
    - Scores: a Dictionary from each CVE ID (compared exactly) to a hashtable with Id, Status
      (Fresh, Stale or Failed), RetrievedAt (UTC, $null when Failed), Cvss, CvssVersion,
      CvssSource, PrimaryCvss, PrimaryCvssVersion (all $null without a score) and Reason (why
      the CVE Failed, $null otherwise).
    - Source: the HeadStart.Source of the NVD. Unavailable when no request got an answer, Stale
      when an older saved answer was used, Fresh otherwise; RetrievedAt is the time of the oldest
      answer used. Without CVE IDs, the NVD is not asked and Source is $null.

    A failed request, or an answer that is not in the documented form, fails only the CVEs it
    was for, with one warning; the other requests are still sent.

    The progress bar shows how many CVEs are looked up. It moves after each request, so it can
    stand still during the gap between two requests and the wait before a retry.
.PARAMETER CveId
    The CVE IDs to look up. May be empty.
.PARAMETER ApiUrl
    The address of the NVD API, https only: the NvdApiUrl setting. /rest/json/cves/2.0 is added.
.PARAMETER BatchSize
    The most CVE IDs in one request, 1 to 100: the NvdBatchSize setting.
.PARAMETER ApiKey
    The NVD API key as Get-HeadStartNvdAccess returns it. Leave it out without a key.
.PARAMETER MinimumIntervalMilliseconds
    The gap between two NVD requests, as Get-HeadStartNvdAccess returns it.
.PARAMETER CachePath
    The cache folder: the CachePath setting.
.PARAMETER CacheMaxAgeHours
    Hours an answer in the cache stays fresh, 1 to 720: the CacheMaxAgeHours setting.
.PARAMETER TimeoutSeconds
    Seconds one attempt may take, 1 to 300: the HttpTimeoutSeconds setting.
.PARAMETER MaxAttempts
    Attempts in total, 1 to 10: the HttpMaxAttempts setting.
.PARAMETER RetryDelaySeconds
    The first wait when the source does not say how long, 1 to 60: the HttpRetryDelaySeconds setting.
.PARAMETER MaxRetryWaitSeconds
    The longest wait between two attempts, 1 to 3600: the HttpMaxRetryWaitSeconds setting.
.EXAMPLE
    $access = Get-HeadStartNvdAccess -SecretName 'HeadStart-NvdApiKey' -IntervalMilliseconds 6000 -ApiKeyIntervalMilliseconds 600
    $http = @{ CachePath = 'cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
    $nvd = Get-HeadStartNvdCvss -CveId 'CVE-2023-4911', 'CVE-2016-2781' -ApiUrl 'https://services.nvd.nist.gov' -BatchSize 100 -ApiKey $access.ApiKey -MinimumIntervalMilliseconds $access.MinimumIntervalMilliseconds @http
    $nvd.Scores['CVE-2023-4911'].Cvss

    Returns 7.8, the CVSS 3.1 score of CVE-2023-4911; $nvd.Source is the state of the NVD.
#>
function Get-HeadStartNvdCvss {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        # -cmatch, not ValidatePattern: ValidatePattern ignores letter case.
        [ValidateScript({ $_ -cmatch '\ACVE-[0-9]{4}-[0-9]{4,}\z' }, ErrorMessage = "'{0}' is not a CVE ID such as CVE-2023-4911.")]
        [string[]]$CveId,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$ApiUrl,

        [Parameter(Mandatory)]
        [ValidateRange(1, 100)]
        [int]$BatchSize,

        [Parameter()]
        [ValidateNotNull()]
        [securestring]$ApiKey,

        [Parameter(Mandatory)]
        [ValidateRange(0, 3600000)]
        [int]$MinimumIntervalMilliseconds,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CachePath,

        [Parameter(Mandatory)]
        [ValidateRange(1, 720)]
        [int]$CacheMaxAgeHours,

        [Parameter(Mandatory)]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds,

        [Parameter(Mandatory)]
        [ValidateRange(1, 10)]
        [int]$MaxAttempts,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$RetryDelaySeconds,

        [Parameter(Mandatory)]
        [ValidateRange(1, 3600)]
        [int]$MaxRetryWaitSeconds
    )

    $progressActivity = 'Looking up CVSS scores in the NVD'
    $unreadable = 'The answer of the NVD could not be read: it is not in the form the NVD API documents.'

    # Each ID once, in ordinal order: the same IDs always give the same requests.
    $ids = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($id in $CveId) {
        $null = $ids.Add($id)
    }
    $sortedIds = [string[]]@($ids)

    $scores = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)
    if ($sortedIds.Count -eq 0) {
        return @{ Scores = $scores; Source = $null }
    }

    # The key is only turned into text here, for the header; it is never written anywhere else.
    $headers = @{}
    if ($PSBoundParameters.ContainsKey('ApiKey')) {
        $headers['apiKey'] = [System.Net.NetworkCredential]::new('', $ApiKey).Password
    }

    $request = @{
        Source                      = 'NVD'
        Method                      = 'Get'
        Headers                     = $headers
        MinimumIntervalMilliseconds = $MinimumIntervalMilliseconds
        CachePath                   = $CachePath
        CacheMaxAgeHours            = $CacheMaxAgeHours
        TimeoutSeconds              = $TimeoutSeconds
        MaxAttempts                 = $MaxAttempts
        RetryDelaySeconds           = $RetryDelaySeconds
        MaxRetryWaitSeconds         = $MaxRetryWaitSeconds
    }
    $baseUri = '{0}/rest/json/cves/2.0' -f $ApiUrl.AbsoluteUri.TrimEnd('/')

    # The answers that were used, for the state of the NVD, and the reason of the first failure.
    $used = [System.Collections.Generic.List[hashtable]]::new()
    $firstReason = $null
    $requestCount = 0

    for ($start = 0; $start -lt $sortedIds.Count; $start += $BatchSize) {
        # $start IDs are done here, also when their request failed.
        $progress = @{
            Activity        = $progressActivity
            Status          = "$start of $($sortedIds.Count) CVE(s) looked up"
            PercentComplete = [int](100 * $start / $sortedIds.Count)
        }
        Write-Progress @progress

        $batch = @($sortedIds[$start..([Math]::Min($start + $BatchSize, $sortedIds.Count) - 1)])
        $uri = [uri]('{0}?cveIds={1}' -f $baseUri, ($batch -join ','))

        # Same pattern as in Invoke-HeadStartApiRequest: the error stream merged into the output,
        # so a failed request is seen here instead of stopping the caller.
        $requestCount++
        $records = @(Invoke-HeadStartApiRequest @request -Uri $uri -ErrorAction Continue 2>&1)
        $answer = $records | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
        $errors = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })

        $reason = $null
        $found = $null
        if ($null -eq $answer) {
            $message = if ($errors.Count -gt 0) { $errors[-1].Exception.Message } else { 'no answer was returned.' }
            $reason = "The NVD could not be asked: $message"
            Write-Warning "The NVD could not be asked about $($batch.Count) CVE(s): $message They are not scored."
        } else {
            # An answer with errors next to it: the answer is valid, such as when the cache file
            # could not be written. The errors are passed on as they are.
            foreach ($record in $errors) {
                $PSCmdlet.WriteError($record)
            }
            # The CVEs of the answer, by ID. Any part not in the documented form makes the whole
            # answer unusable: a CVE whose entry cannot be read would otherwise look unknown.
            # -NoEnumerate: without it, a JSON list with one object would come out as that object.
            $data = $null
            try {
                $data = ConvertFrom-Json -InputObject $answer.Content -AsHashtable -NoEnumerate -ErrorAction Stop
            } catch {
                Write-Verbose "The answer of the NVD is not valid JSON: $($_.Exception.Message)"
            }
            # Assigned inside the if, not as $x = if (...): that would unroll a list of one.
            $vulnerabilities = $null
            if ($data -is [System.Collections.IDictionary]) {
                $vulnerabilities = $data['vulnerabilities']
            }
            $isValid = $vulnerabilities -is [System.Collections.IList]
            # More results than in the list: the answer holds only part of them.
            if ($isValid -and $data.Contains('totalResults')) {
                $total = $data['totalResults']
                $isValid = ($total -is [int] -or $total -is [long]) -and $total -le $vulnerabilities.Count
            }
            $found = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)
            foreach ($entry in @($vulnerabilities)) {
                if (-not $isValid) {
                    break
                }
                if ($entry -isnot [System.Collections.IDictionary] -or $entry['cve'] -isnot [hashtable]) {
                    $isValid = $false
                    break
                }
                try {
                    $picked = ConvertFrom-HeadStartNvdCve -Cve $entry['cve'] -ErrorAction Stop
                } catch [System.Management.Automation.ParameterBindingException] {
                    # The CVE has no valid ID.
                    $isValid = $false
                    break
                }
                $found[$picked.Id] = $picked
            }
            if (-not $isValid) {
                $found = $null
            }
            if ($null -eq $found) {
                $reason = $unreadable
                Write-Warning "$unreadable $($batch.Count) CVE(s) are not scored."
            }
        }

        if ($null -ne $reason) {
            if ($null -eq $firstReason) {
                $firstReason = $reason
            }
            foreach ($id in $batch) {
                $scores[$id] = @{
                    Id = $id; Status = 'Failed'; RetrievedAt = $null; Cvss = $null; CvssVersion = $null
                    CvssSource = $null; PrimaryCvss = $null; PrimaryCvssVersion = $null; Reason = $reason
                }
            }
            continue
        }

        $used.Add($answer)
        foreach ($id in $batch) {
            # A CVE in no answer is not known to the NVD: it has no score.
            $picked = if ($found.ContainsKey($id)) { $found[$id] } else { @{} }
            $scores[$id] = @{
                Id                 = $id
                Status             = $answer.Status
                RetrievedAt        = $answer.RetrievedAt
                Cvss               = $picked['Cvss']
                CvssVersion        = $picked['CvssVersion']
                CvssSource         = $picked['CvssSource']
                PrimaryCvss        = $picked['PrimaryCvss']
                PrimaryCvssVersion = $picked['PrimaryCvssVersion']
                Reason             = $null
            }
        }
    }

    Write-Progress -Activity $progressActivity -Status "$($sortedIds.Count) of $($sortedIds.Count) CVE(s) looked up" -PercentComplete 100
    Write-Progress -Activity $progressActivity -Completed
    Write-Verbose "Asked the NVD about $($sortedIds.Count) CVE(s) in $requestCount request(s)."

    # The state of the NVD, from the answers that were used.
    if ($used.Count -eq 0) {
        $source = New-HeadStartSource -Name 'NVD' -Status 'Unavailable' -Reason "No CVE could be looked up in the NVD: $firstReason"
    } else {
        $oldest = $used[0].RetrievedAt
        $isStale = $false
        foreach ($item in $used) {
            if ($item.RetrievedAt -lt $oldest) {
                $oldest = $item.RetrievedAt
            }
            if ($item.Status -eq 'Stale') {
                $isStale = $true
            }
        }
        if ($isStale) {
            $source = New-HeadStartSource -Name 'NVD' -Status 'Stale' -RetrievedAt $oldest -Reason 'The NVD could not be reached for some requests, so older saved answers were used.'
        } else {
            $source = New-HeadStartSource -Name 'NVD' -Status 'Fresh' -RetrievedAt $oldest
        }
    }

    @{ Scores = $scores; Source = $source }
}
