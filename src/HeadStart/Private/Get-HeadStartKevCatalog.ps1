<#
.SYNOPSIS
    Downloads the CISA KEV catalog and gives the set of CVE IDs on it and the state of the catalog.
.DESCRIPTION
    The CISA catalog of Known Exploited Vulnerabilities (KEV) lists the CVEs that are being
    exploited. CISA publishes it as one JSON file, so one request gives the whole catalog. The
    request goes through Invoke-HeadStartApiRequest, so it uses the cache, the time limit and the
    retries, and an older saved copy when the catalog cannot be reached.

    The result is one hashtable with:
    - CveIds: a HashSet of the CVE IDs on the catalog, compared exactly; $null when the catalog
      could not be downloaded or read. $null means not known: no CVE then counts as "not on KEV".
    - Source: the HeadStart.Source of the catalog, named KEV. Fresh, Stale (an older saved copy
      was used) or Unavailable, with the reason and one warning.

    The catalog is used only when every entry has a valid CVE ID: an entry that cannot be read
    would otherwise make its CVE look "not on KEV".
.PARAMETER Url
    The address of the catalog, https only: the KevCatalogUrl setting.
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
    $config = Import-HeadStartConfig
    $http = @{ CachePath = 'cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
    $kev = Get-HeadStartKevCatalog -Url $config.KevCatalogUrl @http
    $kev.CveIds.Contains('CVE-2023-4911')

    Returns True: CVE-2023-4911 is on the KEV catalog. $kev.Source is the state of the catalog.
#>
function Get-HeadStartKevCatalog {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$Url,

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

    $request = @{
        Source                      = 'KEV'
        Method                      = 'Get'
        Uri                         = $Url
        # One request per run, so it needs no gap.
        MinimumIntervalMilliseconds = 0
        CachePath                   = $CachePath
        CacheMaxAgeHours            = $CacheMaxAgeHours
        TimeoutSeconds              = $TimeoutSeconds
        MaxAttempts                 = $MaxAttempts
        RetryDelaySeconds           = $RetryDelaySeconds
        MaxRetryWaitSeconds         = $MaxRetryWaitSeconds
    }

    # Same pattern as in Get-HeadStartNvdCvss: the error stream merged into the output, so a
    # failed request is seen here instead of stopping the caller.
    $records = @(Invoke-HeadStartApiRequest @request -ErrorAction Continue 2>&1)
    $answer = $records | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
    $errors = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })

    if ($null -eq $answer) {
        $message = if ($errors.Count -gt 0) { $errors[-1].Exception.Message } else { 'no answer was returned.' }
        $reason = "The CISA KEV catalog could not be downloaded: $message"
        Write-Warning "$reason KEV is not checked for any CVE."
        return @{ CveIds = $null; Source = New-HeadStartSource -Name 'KEV' -Status 'Unavailable' -Reason $reason }
    }

    # An answer with errors next to it is valid, such as when the cache file could not be
    # written. The errors are passed on as they are.
    foreach ($record in $errors) {
        $PSCmdlet.WriteError($record)
    }

    # -NoEnumerate: without it, a JSON list with one object would come out as that object.
    $data = $null
    try {
        $data = ConvertFrom-Json -InputObject $answer.Content -AsHashtable -NoEnumerate -ErrorAction Stop
    } catch {
        Write-Verbose "The CISA KEV catalog is not valid JSON: $($_.Exception.Message)"
    }
    # Assigned inside the if, not as $x = if (...): that would unroll a list of one.
    $vulnerabilities = $null
    if ($data -is [System.Collections.IDictionary]) {
        $vulnerabilities = $data['vulnerabilities']
    }
    $isValid = $vulnerabilities -is [System.Collections.IList]

    $cveIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    if ($isValid) {
        foreach ($entry in $vulnerabilities) {
            $id = $null
            if ($entry -is [System.Collections.IDictionary]) {
                $id = $entry['cveID']
            }
            # -cmatch: a CVE ID is in upper case; -match would also accept cve-2023-4911.
            if ($id -isnot [string] -or $id -cnotmatch '\ACVE-[0-9]{4}-[0-9]{4,}\z') {
                $isValid = $false
                break
            }
            $null = $cveIds.Add($id)
        }
    }

    if (-not $isValid) {
        $reason = 'The CISA KEV catalog could not be read: it is not in the form CISA documents.'
        Write-Warning "$reason KEV is not checked for any CVE."
        return @{ CveIds = $null; Source = New-HeadStartSource -Name 'KEV' -Status 'Unavailable' -Reason $reason }
    }

    Write-Verbose "The CISA KEV catalog lists $($cveIds.Count) CVE(s)."

    if ($answer.Status -eq 'Stale') {
        $source = New-HeadStartSource -Name 'KEV' -Status 'Stale' -RetrievedAt $answer.RetrievedAt -Reason 'The CISA KEV catalog could not be reached, so an older saved copy was used.'
    } else {
        $source = New-HeadStartSource -Name 'KEV' -Status 'Fresh' -RetrievedAt $answer.RetrievedAt
    }

    @{ CveIds = $cveIds; Source = $source }
}
