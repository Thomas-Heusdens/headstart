<#
.SYNOPSIS
    Fetches the full OSV record of one vulnerability ID.
.DESCRIPTION
    The querybatch request of OSV only returns the IDs of the vulnerabilities. This function asks
    OSV for the full record of one ID, at /v1/vulns/<ID>: its details, aliases and the affected
    packages with their version ranges.

    The request goes through Invoke-HeadStartApiRequest, so it uses the cache, the time limit and
    the retries, and an older saved answer when OSV cannot be reached.

    The result is one hashtable with:
    - Id: the ID that was asked for.
    - Status: Fresh, Stale (an older saved answer was used) or Failed (no usable record).
    - RetrievedAt: when the answer arrived (UTC); $null without answer.
    - Record: the record as a hashtable, read from the JSON of the answer; $null when Failed.
    - Reason: why the record Failed; $null otherwise.

    A record is only used when it is a JSON object whose id is exactly the ID that was asked for.
    A failure writes no warning: it is in Status and Reason, so the caller can report many failed
    records in one warning.
.PARAMETER Id
    The vulnerability ID, such as DEBIAN-CVE-2010-4756: letters, digits, '.', '_' and '-' only,
    starting with a letter or digit, at most 128 characters.
.PARAMETER ApiUrl
    The address of the OSV API, https only: the OsvApiUrl setting. /v1/vulns/<ID> is added to it.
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
    $result = Get-HeadStartOsvRecord -Id 'DEBIAN-CVE-2010-4756' -ApiUrl 'https://api.osv.dev' @http
    $result.Record['affected'] | ForEach-Object { $_['package']['ecosystem'] }

    Fetches one record and shows the ecosystems it affects.
#>
function Get-HeadStartOsvRecord {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        # The ID is put in the address, so it may never hold '/', '?', '%' or a space.
        [Parameter(Mandatory)]
        [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z', ErrorMessage = "'{0}' is not a valid OSV ID: use letters, digits, '.', '_' and '-', starting with a letter or digit.")]
        [string]$Id,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$ApiUrl,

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

    $result = @{
        Id          = $Id
        Status      = 'Failed'
        RetrievedAt = $null
        Record      = $null
        Reason      = $null
    }

    # OSV documents no rate limit, so its requests need no gap (MinimumIntervalMilliseconds 0).
    $request = @{
        Source                      = 'OSV'
        Method                      = 'Get'
        Uri                         = [uri]('{0}/v1/vulns/{1}' -f $ApiUrl.AbsoluteUri.TrimEnd('/'), $Id)
        MinimumIntervalMilliseconds = 0
        CachePath                   = $CachePath
        CacheMaxAgeHours            = $CacheMaxAgeHours
        TimeoutSeconds              = $TimeoutSeconds
        MaxAttempts                 = $MaxAttempts
        RetryDelaySeconds           = $RetryDelaySeconds
        MaxRetryWaitSeconds         = $MaxRetryWaitSeconds
    }

    # Same pattern as in Invoke-HeadStartOsvQueryBatch: the error stream merged into the output,
    # so a failed request is seen here instead of stopping the caller.
    $records = @(Invoke-HeadStartApiRequest @request -ErrorAction Continue 2>&1)
    $answer = $records | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
    $errors = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })

    if ($null -eq $answer) {
        $message = if ($errors.Count -gt 0) { $errors[-1].Exception.Message } else { 'no answer was returned.' }
        $result.Reason = "OSV could not give the record: $message"
        return $result
    }

    # An answer with errors next to it: the answer is valid, such as when the cache file could
    # not be written. The errors are passed on as they are.
    foreach ($record in $errors) {
        $PSCmdlet.WriteError($record)
    }

    $result.RetrievedAt = $answer.RetrievedAt

    # -NoEnumerate: without it, a JSON list with one object would come out as that object.
    $data = $null
    try {
        $data = ConvertFrom-Json -InputObject $answer.Content -AsHashtable -NoEnumerate -ErrorAction Stop
    } catch {
        Write-Verbose "The answer of OSV for $Id is not valid JSON: $($_.Exception.Message)"
    }

    # -ceq: the record must be of exactly this ID, also in letter case. A value from the answer is
    # never put in the reason.
    if ($data -isnot [System.Collections.IDictionary] -or $data['id'] -isnot [string] -or $data['id'] -cne $Id) {
        $result.Reason = 'The answer of OSV could not be read: it is not the record of this ID in the form the OSV API documents.'
        return $result
    }

    $result.Status = $answer.Status
    $result.Record = $data
    $result
}
