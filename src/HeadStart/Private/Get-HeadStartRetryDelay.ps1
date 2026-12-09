<#
.SYNOPSIS
    Returns the number of seconds to wait before the next attempt of an HTTP request.
.DESCRIPTION
    A server that is busy or limits the number of requests can say in the Retry-After header
    how long a client should wait. The value is a number of seconds (120) or an HTTP date
    (Wed, 09 Dec 2026 10:01:00 GMT), in one of the three date formats an HTTP client must
    accept.

    - A valid Retry-After value gives the seconds the server asks for: a part of a second is
      rounded up, and a date in the past gives 0. When that is longer than MaxWaitSeconds,
      nothing is returned, so the caller stops instead of waiting that long.
    - Without a Retry-After value, or with an invalid one, the wait doubles with every
      attempt: BaseDelaySeconds after the first attempt, twice that after the second, and so
      on, but never longer than MaxWaitSeconds.

    An invalid value gets a verbose message; the value itself is not repeated, because it
    comes from the server.
.PARAMETER RetryAfter
    The value of the Retry-After header, or nothing when the response had none.
.PARAMETER Attempt
    The number of the attempt that just failed: 1 for the first request.
.PARAMETER BaseDelaySeconds
    The wait after the first attempt when the server gives no Retry-After value.
.PARAMETER MaxWaitSeconds
    The longest wait.
.PARAMETER Now
    The current time, to compute the wait until an HTTP date. Default: the current UTC time.
.EXAMPLE
    Get-HeadStartRetryDelay -Attempt 3 -BaseDelaySeconds 2 -MaxWaitSeconds 120

    Returns 8: no Retry-After value, so 2, 4 and then 8 seconds.
.EXAMPLE
    Get-HeadStartRetryDelay -RetryAfter '3600' -Attempt 1 -BaseDelaySeconds 2 -MaxWaitSeconds 120

    Returns nothing: the server asks to wait an hour, longer than 120 seconds.
#>
function Get-HeadStartRetryDelay {
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [AllowEmptyString()]
        [string]$RetryAfter,

        [Parameter(Mandatory)]
        [ValidateRange('Positive')]
        [int]$Attempt,

        [Parameter(Mandatory)]
        [ValidateRange('Positive')]
        [int]$BaseDelaySeconds,

        [Parameter(Mandatory)]
        [ValidateRange('Positive')]
        [int]$MaxWaitSeconds,

        # A DateTimeOffset cannot be $null: binding $null already fails on the type conversion.
        [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow
    )

    # The three HTTP date formats: IMF-fixdate, rfc850-date and asctime-date.
    $httpDateFormats = [string[]]@(
        # Adapted from [R55], see docs/REFERENCES.md
        "ddd, dd MMM yyyy HH':'mm':'ss 'GMT'"
        "dddd, dd-MMM-yy HH':'mm':'ss 'GMT'"
        "ddd MMM d HH':'mm':'ss yyyy"
    )

    # A [string] parameter turns $null into an empty string, so Trim() is always safe.
    $value = $RetryAfter.Trim()
    $requestedSeconds = $null

    if ($value -cmatch '\A[0-9]+\z') {
        # [0-9], not \d: \d also matches digits of other scripts. A double holds any length.
        $requestedSeconds = [double]::Parse($value, [cultureinfo]::InvariantCulture)
    } elseif ($value -ne '') {
        # A two-digit year (rfc850-date) is read as at most 50 years ahead, else in the past.
        $culture = [cultureinfo]::InvariantCulture.Clone()
        $culture.DateTimeFormat.Calendar.TwoDigitYearMax = $Now.Year + 50
        # AssumeUniversal: asctime-date has no time zone and is UTC; without it, the local
        # time zone would be used. AllowInnerWhite: asctime-date pads a one-digit day with a space.
        $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AllowInnerWhite'
        $date = [DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParseExact($value, $httpDateFormats, $culture, $styles, [ref]$date)) {
            $requestedSeconds = [Math]::Max(0, ($date - $Now).TotalSeconds)
        } else {
            Write-Verbose 'The Retry-After value is not a number of seconds or an HTTP date, so the doubling delay is used.'
        }
    }

    if ($null -ne $requestedSeconds) {
        # Round up, so the next request never comes before the time the server asked for.
        $seconds = [Math]::Ceiling($requestedSeconds)
        if ($seconds -gt $MaxWaitSeconds) {
            Write-Verbose "The server asks to wait $seconds seconds, longer than the longest wait of $MaxWaitSeconds seconds."
            return
        }
        return [int]$seconds
    }

    # BaseDelaySeconds times 2 to the power of (Attempt - 1). A huge power becomes infinity,
    # which Min turns into MaxWaitSeconds, so a high attempt number never overflows.
    $doublingDelay = $BaseDelaySeconds * [Math]::Pow(2, $Attempt - 1)
    [int][Math]::Min($doublingDelay, $MaxWaitSeconds)
}
