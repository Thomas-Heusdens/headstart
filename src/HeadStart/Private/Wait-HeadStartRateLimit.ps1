# The moment of the last request per data source, for Wait-HeadStartRateLimit. It lives in the
# module, so it is kept between calls during a session; source names ignore case.
$script:lastRequestTimes = [System.Collections.Generic.Dictionary[string, datetime]]::new([System.StringComparer]::OrdinalIgnoreCase)

<#
.SYNOPSIS
    Waits until the next request to a data source may go, so requests keep a minimum gap.
.DESCRIPTION
    A data source can limit how many requests it accepts in a period, such as 5 requests per
    30 seconds. Keeping a fixed gap between two requests to the same source stays under that
    limit: 30 / 5 = one request every 6000 milliseconds.

    The function remembers, per source, the moment its last request could go. When the next
    request comes earlier than the gap allows, it waits for the rest of the gap; otherwise it
    returns at once. The first request to a source never waits, and every source has its own gap.

    The wait is never longer than the gap itself, also when the clock of the computer was set
    back. The moments are kept in the module, so they are only shared by calls in the same
    PowerShell session.
.PARAMETER Source
    The name of the data source, such as NVD. Case is ignored.
.PARAMETER MinimumIntervalMilliseconds
    The minimum gap between two requests to the source, 0 to 3600000 milliseconds. 0 never waits.
.EXAMPLE
    Wait-HeadStartRateLimit -Source 'NVD' -MinimumIntervalMilliseconds 6000

    Returns at once for the first request to NVD; a second call 1.5 seconds later waits 4.5 seconds.
#>
function Wait-HeadStartRateLimit {
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Source,

        [Parameter(Mandatory)]
        [ValidateRange(0, 3600000)]
        [int]$MinimumIntervalMilliseconds
    )

    # Get-Date instead of a .NET call, so the tests can set the clock.
    $now = Get-Date -AsUTC
    $sendAt = $now

    $lastRequest = [datetime]::MinValue
    if ($script:lastRequestTimes.TryGetValue($Source, [ref]$lastRequest)) {
        $waitMilliseconds = [Math]::Ceiling(($lastRequest.AddMilliseconds($MinimumIntervalMilliseconds) - $now).TotalMilliseconds)
        # A clock that was set back would otherwise ask for a wait longer than the gap.
        $waitMilliseconds = [Math]::Min($waitMilliseconds, $MinimumIntervalMilliseconds)
        if ($waitMilliseconds -gt 0) {
            Write-Verbose "Waiting $waitMilliseconds ms before the next request to ${Source}: at most one request every $MinimumIntervalMilliseconds ms."
            Start-Sleep -Milliseconds $waitMilliseconds
            $sendAt = $now.AddMilliseconds($waitMilliseconds)
        }
    }

    $script:lastRequestTimes[$Source] = $sendAt
}
