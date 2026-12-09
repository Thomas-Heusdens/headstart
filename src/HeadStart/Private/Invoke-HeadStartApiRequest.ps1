<#
.SYNOPSIS
    Sends one request to a data source through the cache and returns the answer.
.DESCRIPTION
    The one function the data source functions use for a request. In order:

    1. A fresh answer in the cache (younger than CacheMaxAgeHours) is returned at once, without
       a request and without waiting for the rate limit.
    2. Otherwise it waits for the rate limit of the source (Wait-HeadStartRateLimit), sends the
       request (Invoke-HeadStartHttpRequest, with its time limit and retries), saves the answer
       in the cache and returns it.
    3. When the source cannot be reached (a time-out, no connection, server errors or HTTP 429
       after the last attempt) and the cache holds an older answer, that answer is returned
       with Status Stale and a warning that says why and from when it is.
    4. Otherwise the error of the request is written and nothing is returned. A source that
       refuses the request (any other status, a redirect) never gets an old answer: the request
       itself is wrong, and an old answer would hide that.

    The result is a hashtable with Content (the answer as text), Status (Fresh or Stale),
    RetrievedAt (when the answer arrived, UTC) and FromCache. When the answer cannot be saved
    in the cache, it is still returned, with the cache error.

    Header values, such as an API key, are never shown and never saved.
.PARAMETER Source
    The name of the data source, such as OSV: 1 to 32 letters and digits. Also the name of its
    folder in the cache.
.PARAMETER Method
    The HTTP method: Get or Post.
.PARAMETER Uri
    The absolute https address of the request.
.PARAMETER Body
    The JSON body of a POST request. Leave it out for a GET request.
.PARAMETER Headers
    Extra request headers, such as an API key. Never part of the cache.
.PARAMETER MinimumIntervalMilliseconds
    The minimum gap between two requests to this source, 0 to 3600000 milliseconds.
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
    Invoke-HeadStartApiRequest -Source 'OSV' -Method Get -Uri 'https://api.example.test/v1/vulns/DSA-5514-1' -MinimumIntervalMilliseconds 0 @http

    Returns @{ Content = '{...}'; Status = 'Fresh'; RetrievedAt = ...; FromCache = $false } the
    first time, and the same answer from the cache for the next 24 hours.
#>
function Invoke-HeadStartApiRequest {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('\A[A-Za-z0-9]{1,32}\z', ErrorMessage = "'{0}' is not a valid source name: use 1 to 32 letters and digits.")]
        [string]$Source,

        [Parameter(Mandatory)]
        [ValidateSet('Get', 'Post')]
        [string]$Method,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$Uri,

        [Parameter()]
        [AllowEmptyString()]
        [string]$Body = '',

        [Parameter()]
        [ValidateNotNull()]
        [hashtable]$Headers = @{},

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

    # Failures after which an older answer may be used: the source could not be reached.
    $unreachableErrorIds = @('HeadStartHttpTimedOut', 'HeadStartHttpConnectFailed', 'HeadStartHttpServerError', 'HeadStartHttpRateLimited')

    $cacheFile = Get-HeadStartCacheFile -CachePath $CachePath -Source $Source -Method $Method -Uri $Uri -Body $Body
    $cached = Get-HeadStartCacheEntry -Path $cacheFile -MaxAgeHours $CacheMaxAgeHours

    if ($cached -and $cached.IsFresh) {
        Write-Verbose "Using the saved answer of $Source from $($cached.RetrievedAt.ToString('u', [System.Globalization.CultureInfo]::InvariantCulture))."
        return @{ Content = $cached.Content; Status = 'Fresh'; RetrievedAt = $cached.RetrievedAt; FromCache = $true }
    }

    Wait-HeadStartRateLimit -Source $Source -MinimumIntervalMilliseconds $MinimumIntervalMilliseconds

    $request = @{
        Uri                 = $Uri
        Method              = $Method
        Headers             = $Headers
        TimeoutSeconds      = $TimeoutSeconds
        MaxAttempts         = $MaxAttempts
        RetryDelaySeconds   = $RetryDelaySeconds
        MaxRetryWaitSeconds = $MaxRetryWaitSeconds
    }
    if ($Body -ne '') {
        $request['Body'] = $Body
    }

    # The error stream is merged into the output (2>&1), so this function decides what the caller
    # sees. -ErrorVariable is not used: it also collects the errors the request function caught
    # itself, such as a time-out before a successful retry. -ErrorAction Continue keeps a caller's
    # Stop preference from turning the error into an exception. An exception that is not an HTTP
    # failure is not caught and stops the caller.
    $output = @(Invoke-HeadStartHttpRequest @request -ErrorAction Continue 2>&1)
    $httpError = $output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | Select-Object -Last 1

    if ($null -eq $httpError) {
        $content = -join ($output | ForEach-Object { [string]$_ })
        $retrievedAt = Get-Date -AsUTC
        Save-HeadStartCacheEntry -Path $cacheFile -Content $content -RetrievedAt $retrievedAt
        return @{ Content = $content; Status = 'Fresh'; RetrievedAt = $retrievedAt; FromCache = $false }
    }

    $errorId = ($httpError.FullyQualifiedErrorId -split ',')[0]

    if ($cached -and $errorId -in $unreachableErrorIds) {
        $from = $cached.RetrievedAt.ToString('u', [System.Globalization.CultureInfo]::InvariantCulture)
        Write-Warning "$Source could not be reached: $($httpError.Exception.Message) HeadStart uses the saved answer from $from instead."
        return @{ Content = $cached.Content; Status = 'Stale'; RetrievedAt = $cached.RetrievedAt; FromCache = $true }
    }

    $PSCmdlet.WriteError($httpError)
}
