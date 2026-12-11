<#
.SYNOPSIS
    Asks OSV which vulnerabilities affect each lookup key, in batches, following every page.
.DESCRIPTION
    Sends the lookup keys from Group-HeadStartPackageVersion to the querybatch request of the OSV
    API: at most BatchSize package versions per request, each as ecosystem, source package name
    and source version. OSV answers with the IDs of the vulnerabilities per package version.
    When a result is too large, OSV sends part of it with a next_page_token; the function then
    asks again for those package versions only, with that token, until no token is left.

    Every request goes through Invoke-HeadStartApiRequest, so it uses the cache, the time limit
    and the retries, and an older saved answer when OSV cannot be reached. The JSON of a request
    is the same for the same keys, so the cache can answer it.

    The result is one List of hashtables, one per key in input order, with:
    - Key: the lookup key itself.
    - Status: Fresh, Stale (an older saved answer was used) or Failed (no usable answer).
    - RetrievedAt: when the oldest answer used for the key arrived (UTC); $null without answer.
    - VulnIds: the vulnerability IDs, each once; empty when OSV knows none for the version.
    - Reason: why the key Failed; $null otherwise.

    A failed request or an answer that cannot be read only fails the keys it was for, with one
    warning; the other keys are still asked. An empty ID list means OSV answered and lists no
    vulnerability for that version, never that the request failed.

    With -WithoutVersion, the version is left out of each query, so OSV lists every record it has
    for the package in that ecosystem, whatever the version. This shows whether OSV knows the
    package at all: one ID is enough, so the next page is only asked for while a key has no ID
    yet. VulnIds then holds the records found so far, not the vulnerabilities of the version.
.PARAMETER LookupKey
    The lookup keys: hashtables with Ecosystem, Name and Version, as Group-HeadStartPackageVersion
    returns them. May be empty.
.PARAMETER ApiUrl
    The address of the OSV API, https only: the OsvApiUrl setting. /v1/querybatch is added to it.
.PARAMETER BatchSize
    The most package versions in one request, 1 to 1000: the OsvBatchSize setting.
.PARAMETER WithoutVersion
    Leaves the version out of each query, to find out whether OSV has any record of the package
    in its ecosystem.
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
    $http = @{ CachePath = 'cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
    $results = Invoke-HeadStartOsvQueryBatch -LookupKey $keys -ApiUrl 'https://api.osv.dev' -BatchSize 1000 @http
    $results | ForEach-Object { '{0} {1}: {2} {3}' -f $_.Key.Name, $_.Key.Version, $_.Status, $_.VulnIds.Count }

    Asks OSV about every lookup key and shows the status and number of vulnerabilities of each.
.EXAMPLE
    $known = Invoke-HeadStartOsvQueryBatch -LookupKey $keys -ApiUrl 'https://api.osv.dev' -BatchSize 1000 -WithoutVersion @http
    $known | Where-Object { $_.Status -ne 'Failed' -and $_.VulnIds.Count -eq 0 } | ForEach-Object { $_.Key.Name }

    Shows the packages OSV has no record of at all in their ecosystem.
#>
function Invoke-HeadStartOsvQueryBatch {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[hashtable]])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [ValidateScript({
                $_.Ecosystem -is [string] -and $_.Ecosystem -ne '' -and
                $_.Name -is [string] -and $_.Name -ne '' -and
                $_.Version -is [string] -and $_.Version -ne ''
            }, ErrorMessage = 'A lookup key needs Ecosystem, Name and Version as text that is not empty.')]
        [hashtable[]]$LookupKey,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$ApiUrl,

        [Parameter(Mandatory)]
        [ValidateRange(1, 1000)]
        [int]$BatchSize,

        [Parameter()]
        [switch]$WithoutVersion,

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

    # OSV documents no rate limit, so its requests need no gap (MinimumIntervalMilliseconds 0).
    $request = @{
        Source                      = 'OSV'
        Method                      = 'Post'
        Uri                         = [uri]('{0}/v1/querybatch' -f $ApiUrl.AbsoluteUri.TrimEnd('/'))
        MinimumIntervalMilliseconds = 0
        CachePath                   = $CachePath
        CacheMaxAgeHours            = $CacheMaxAgeHours
        TimeoutSeconds              = $TimeoutSeconds
        MaxAttempts                 = $MaxAttempts
        RetryDelaySeconds           = $RetryDelaySeconds
        MaxRetryWaitSeconds         = $MaxRetryWaitSeconds
    }

    # An ID is later put in the address of a request for its details, so it may only hold
    # letters, digits, '.', '_' and '-': never '/', '?', '%' or a space.
    $idPattern = '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z'
    $unreadable = 'The answer of OSV could not be read: it is not in the form the OSV API documents.'

    # One state per key, in input order. Seen keeps each ID once; Token is the page to ask next.
    $states = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($key in $LookupKey) {
        $states.Add(@{
                Key         = $key
                Status      = 'Fresh'
                RetrievedAt = $null
                VulnIds     = [System.Collections.Generic.List[string]]::new()
                Seen        = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                Reason      = $null
                Token       = $null
            })
    }

    $requestCount = 0
    for ($start = 0; $start -lt $states.Count; $start += $BatchSize) {
        $pending = $states.GetRange($start, [Math]::Min($BatchSize, $states.Count - $start))

        while ($pending.Count -gt 0) {
            # [ordered]: the fields keep their order, so the same keys always give the same JSON
            # text, and with it the same cache file.
            $queries = foreach ($state in $pending) {
                $query = [ordered]@{
                    package = [ordered]@{ ecosystem = $state.Key.Ecosystem; name = $state.Key.Name }
                }
                if (-not $WithoutVersion) {
                    $query['version'] = $state.Key.Version
                }
                if ($state.Token) {
                    $query['page_token'] = $state.Token
                }
                $query
            }
            $body = ConvertTo-Json -InputObject @{ queries = @($queries) } -Depth 4 -Compress

            # Same pattern as in Invoke-HeadStartApiRequest: the error stream merged into the
            # output, so a failed request is seen here instead of stopping the caller.
            $requestCount++
            $records = @(Invoke-HeadStartApiRequest @request -Body $body -ErrorAction Continue 2>&1)
            $answer = $records | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
            $errors = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })

            if ($null -eq $answer) {
                $message = if ($errors.Count -gt 0) { $errors[-1].Exception.Message } else { 'no answer was returned.' }
                foreach ($state in $pending) {
                    $state.Status = 'Failed'
                    $state.Reason = "OSV could not be asked: $message"
                }
                Write-Warning "OSV could not be asked about $($pending.Count) package version(s): $message They are not assessed."
                break
            }

            # An answer with errors next to it: the answer is valid, such as when the cache file
            # could not be written. The errors are passed on as they are.
            foreach ($record in $errors) {
                $PSCmdlet.WriteError($record)
            }

            # -NoEnumerate: without it, a JSON list with one object would come out as that object.
            $data = $null
            try {
                $data = ConvertFrom-Json -InputObject $answer.Content -AsHashtable -NoEnumerate -ErrorAction Stop
            } catch {
                Write-Verbose "The answer of OSV is not valid JSON: $($_.Exception.Message)"
            }
            # Assigned inside the if, not as $results = if (...): the output of an if statement
            # goes through the pipeline, which turns a list of one result into the result itself.
            $results = $null
            if ($data -is [System.Collections.IDictionary]) {
                $results = $data['results']
            }

            # OSV returns the results in the order of the queries, one per query.
            if ($results -isnot [System.Collections.IList] -or $results.Count -ne $pending.Count) {
                foreach ($state in $pending) {
                    $state.Status = 'Failed'
                    $state.Reason = $unreadable
                }
                Write-Warning "$unreadable $($pending.Count) package version(s) are not assessed."
                break
            }

            $next = [System.Collections.Generic.List[hashtable]]::new()
            $unusable = 0

            for ($index = 0; $index -lt $pending.Count; $index++) {
                $state = $pending[$index]
                $result = $results[$index]

                if ($null -eq $state.RetrievedAt -or $answer.RetrievedAt -lt $state.RetrievedAt) {
                    $state.RetrievedAt = $answer.RetrievedAt
                }
                if ($answer.Status -eq 'Stale') {
                    $state.Status = 'Stale'
                }

                # An empty result ({}) has no vulns field: OSV knows no vulnerability for it.
                $ids = [System.Collections.Generic.List[string]]::new()
                $token = $null
                $isValid = $result -is [System.Collections.IDictionary]
                if ($isValid -and $result.Contains('vulns')) {
                    $isValid = $result['vulns'] -is [System.Collections.IList]
                    foreach ($vuln in @($result['vulns'])) {
                        if (-not $isValid) {
                            break
                        }
                        $isValid = $vuln -is [System.Collections.IDictionary] -and $vuln['id'] -is [string] -and $vuln['id'] -cmatch $idPattern
                        if ($isValid) {
                            $ids.Add($vuln['id'])
                        }
                    }
                }
                if ($isValid -and $result.Contains('next_page_token')) {
                    $token = $result['next_page_token']
                    $isValid = $token -is [string] -and $token -ne ''
                }

                if (-not $isValid) {
                    $state.Status = 'Failed'
                    $state.Reason = $unreadable
                    $unusable++
                    continue
                }

                foreach ($id in $ids) {
                    if ($state.Seen.Add($id)) {
                        $state.VulnIds.Add($id)
                    }
                }

                # Without the version, one ID shows that OSV knows the package: no next page needed.
                # A page without IDs can still have a token, when the whole request passes the
                # page limit, so that key is asked again.
                if ($token -and -not ($WithoutVersion -and $state.VulnIds.Count -gt 0)) {
                    # The same token twice would ask for the same page forever.
                    if ($token -ceq $state.Token) {
                        $state.Status = 'Failed'
                        $state.Reason = 'OSV sent the same page twice, so the rest of the result cannot be read.'
                        $unusable++
                        continue
                    }
                    $state.Token = $token
                    $next.Add($state)
                }
            }

            if ($unusable -gt 0) {
                Write-Warning "The answer of OSV could not be used for $unusable package version(s). They are not assessed."
            }
            $pending = $next
        }
    }

    Write-Verbose "Asked OSV about $($states.Count) package version(s) in $requestCount request(s)."

    $output = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($state in $states) {
        $output.Add(@{
                Key         = $state.Key
                Status      = $state.Status
                RetrievedAt = $state.RetrievedAt
                VulnIds     = $state.VulnIds.ToArray()
                Reason      = $state.Reason
            })
    }
    Write-Output -InputObject $output -NoEnumerate
}
