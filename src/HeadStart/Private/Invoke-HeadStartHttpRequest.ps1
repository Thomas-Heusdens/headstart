<#
.SYNOPSIS
    Sends one HTTP request to a data source, with a time limit and retries, and returns the body.
.DESCRIPTION
    The only place where HeadStart sends an HTTP request. Each attempt may take at most
    TimeoutSeconds. Only https addresses are accepted, and redirects are not followed, so
    headers such as an API key only go to the address that was given.

    An attempt that fails for a reason that can pass is tried again, up to MaxAttempts in total:
    HTTP 429 (too many requests), HTTP 500, 502, 503 and 504 (server errors), a time-out and a
    failed connection. Before the next attempt it waits as long as Get-HeadStartRetryDelay says:
    the Retry-After value of the response, or a delay that doubles with every attempt. When the
    source asks to wait longer than MaxRetryWaitSeconds, it stops at once.

    On success (any 2xx status) the body is returned as text. Otherwise nothing is returned and
    one error is written, with the reason and what to do:

    - HeadStartHttpRateLimited: still HTTP 429 after the last attempt, or a wait that is too long.
    - HeadStartHttpServerError: still a server error after the last attempt.
    - HeadStartHttpTimedOut: no answer within TimeoutSeconds in the last attempt.
    - HeadStartHttpConnectFailed: no connection in the last attempt.
    - HeadStartHttpRequestFailed: another status, such as 404, or a redirect. Asking again
      would give the same answer, so there is no second attempt.

    The error does not stop the caller by itself: the caller chooses with -ErrorAction. Any other
    exception is not an HTTP problem and is passed on.

    Header values are never shown: not in an error, not in a verbose message, and not in the
    debug output of Invoke-WebRequest, which is turned off because it lists every request
    header. The errors and verbose messages of this function show the address without its query.
.PARAMETER Uri
    The absolute https address of the request.
.PARAMETER Method
    Get (default) or Post.
.PARAMETER Body
    The JSON body of a Post request, sent as UTF-8.
.PARAMETER Headers
    Extra request headers, such as an API key. Their values are never shown.
.PARAMETER TimeoutSeconds
    Seconds one attempt may take, 1 to 300: the HttpTimeoutSeconds setting.
.PARAMETER MaxAttempts
    Attempts in total, 1 to 10: the HttpMaxAttempts setting.
.PARAMETER RetryDelaySeconds
    Wait after the first failed attempt when the source does not say how long, 1 to 60: the
    HttpRetryDelaySeconds setting.
.PARAMETER MaxRetryWaitSeconds
    Longest wait between two attempts, 1 to 3600: the HttpMaxRetryWaitSeconds setting.
.EXAMPLE
    Invoke-HeadStartHttpRequest -Uri 'https://api.example.test/v1/vulns/CVE-2023-4911' -TimeoutSeconds 30 -MaxAttempts 4 -RetryDelaySeconds 2 -MaxRetryWaitSeconds 120

    Returns the body of the response, trying up to 4 times.
.EXAMPLE
    Invoke-HeadStartHttpRequest -Uri 'https://api.example.test/v1/query' -Method Post -Body '{"package":{"name":"openssl"}}' -TimeoutSeconds 30 -MaxAttempts 4 -RetryDelaySeconds 2 -MaxRetryWaitSeconds 120

    Sends a JSON body with POST and returns the body of the response.
#>
function Invoke-HeadStartHttpRequest {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$Uri,

        [ValidateSet('Get', 'Post')]
        [string]$Method = 'Get',

        [ValidateNotNullOrEmpty()]
        [string]$Body,

        [ValidateNotNull()]
        [hashtable]$Headers = @{},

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

    if ($PSBoundParameters.ContainsKey('Body') -and $Method -ne 'Post') {
        throw 'A -Body needs -Method Post: a GET request has no body.'
    }

    # The address without its query, for messages and as the target of an error.
    $address = $Uri.GetLeftPart([System.UriPartial]::Path)

    $request = @{
        Uri                      = $Uri
        Method                   = $Method
        Headers                  = $Headers
        # The whole request, until the answer arrives.
        ConnectionTimeoutSeconds = $TimeoutSeconds
        # A pause while the body is read.
        OperationTimeoutSeconds  = $TimeoutSeconds
        # Never follow a redirect: headers such as an API key only go to this address.
        MaximumRedirection       = 0
        # Return 4xx and 5xx answers as a response, so their status and Retry-After can be read.
        SkipHttpErrorCheck       = $true
        ErrorAction              = 'Stop'
        # Its debug output lists every request header, an API key included.
        Debug                    = $false
    }
    if ($PSBoundParameters.ContainsKey('Body')) {
        $request['Body'] = $Body
        $request['ContentType'] = 'application/json; charset=utf-8'
    }

    # Answers that can change when asked again a little later.
    $retryStatusCodes = @(429, 500, 502, 503, 504)
    $maxDetailLength = 200
    # No progress bar for each download: the run shows its own progress.
    $ProgressPreference = 'SilentlyContinue'

    $failure = $null
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $failure = $null
        $retryAfter = $null

        try {
            $response = Invoke-WebRequest @request
        } catch {
            $exception = $_.Exception
            if ($_.FullyQualifiedErrorId -like 'MaximumRedirectExceeded,*') {
                $redirectError = @{
                    Message      = "$address answered with a redirect to another address. HeadStart does not follow redirects, so headers such as an API key are only sent to the address in its settings. Check that address."
                    ErrorId      = 'HeadStartHttpRequestFailed'
                    Category     = 'InvalidResult'
                    TargetObject = $address
                }
                Write-Error @redirectError
                return
            }

            if ($exception -is [System.Threading.Tasks.TaskCanceledException] -and $exception.InnerException -is [System.TimeoutException]) {
                $failure = @{
                    ErrorId  = 'HeadStartHttpTimedOut'
                    Category = 'OperationTimeout'
                    Summary  = "no answer within $TimeoutSeconds second(s)"
                    Advice   = 'Check the network connection and the proxy settings, or raise HttpTimeoutSeconds.'
                }
            } elseif ($exception -is [System.Net.Http.HttpRequestException]) {
                # One short line without control characters: the text can come from the network.
                $detail = ($exception.Message -replace '\p{Cc}', ' ').Trim()
                if ($detail.Length -gt $maxDetailLength) {
                    $detail = $detail.Substring(0, $maxDetailLength) + '...'
                }
                $failure = @{
                    ErrorId  = 'HeadStartHttpConnectFailed'
                    Category = 'ConnectionError'
                    Summary  = "no connection ($detail)"
                    Advice   = 'Check the network connection, the proxy settings and the address of the data source.'
                }
            } else {
                # Not an HTTP problem, such as a mistake in the call itself: pass it on.
                throw
            }
        }

        if ($null -eq $failure) {
            $status = [int]$response.StatusCode
            if ($status -ge 200 -and $status -le 299) {
                $content = $response.Content
                # Invoke-WebRequest returns the body of a response that is not text as bytes.
                if ($content -is [byte[]]) {
                    $content = [System.Text.Encoding]::UTF8.GetString($content)
                }
                return [string]$content
            }

            if ($status -notin $retryStatusCodes) {
                $statusError = @{
                    Message      = "$address answered HTTP $status. Asking again would give the same answer: check the address and the request."
                    ErrorId      = 'HeadStartHttpRequestFailed'
                    Category     = 'InvalidResult'
                    TargetObject = $address
                }
                Write-Error @statusError
                return
            }

            $retryAfter = @($response.Headers['Retry-After'])[0]
            if ($status -eq 429) {
                $failure = @{
                    ErrorId  = 'HeadStartHttpRateLimited'
                    Category = 'LimitsExceeded'
                    Summary  = 'HTTP 429'
                    Advice   = 'The data source limits how many requests it accepts. Try again later.'
                }
            } else {
                $failure = @{
                    ErrorId  = 'HeadStartHttpServerError'
                    Category = 'ResourceUnavailable'
                    Summary  = "HTTP $status"
                    Advice   = 'The data source has a problem on its side. Try again later.'
                }
            }
        }

        if ($attempt -eq $MaxAttempts) {
            break
        }

        $wait = Get-HeadStartRetryDelay -RetryAfter $retryAfter -Attempt $attempt -BaseDelaySeconds $RetryDelaySeconds -MaxWaitSeconds $MaxRetryWaitSeconds
        if ($null -eq $wait) {
            $failure.Advice = "It asked to wait longer than HttpMaxRetryWaitSeconds ($MaxRetryWaitSeconds seconds), so HeadStart stopped asking. $($failure.Advice)"
            break
        }

        Write-Verbose "Attempt $attempt of $MaxAttempts for $address failed: $($failure.Summary). Waiting $wait second(s) before the next attempt."
        Start-Sleep -Seconds $wait
    }

    $lastError = @{
        Message      = "The request to $address failed after $attempt attempt(s): $($failure.Summary). $($failure.Advice)"
        ErrorId      = $failure.ErrorId
        Category     = $failure.Category
        TargetObject = $address
    }
    Write-Error @lastError
}
