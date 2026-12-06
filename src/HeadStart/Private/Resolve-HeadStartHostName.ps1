<#
.SYNOPSIS
    Looks up the IP addresses of a host, with a time limit.
.DESCRIPTION
    Starts the lookup with Invoke-HeadStartHostNameLookup and waits at most TimeoutSeconds for
    it. Returns every IP address the name resolves to; an IP address returns itself.

    A name that cannot be resolved, resolves to no addresses or takes too long gives an error
    with the reason and what to check, and nothing is returned. The error does not stop the
    caller by itself: the caller chooses with -ErrorAction, so one failing host never has to
    stop a run.

    Error IDs: HeadStartNameNotResolved (the lookup failed or gave no addresses) and
    HeadStartNameLookupTimedOut (no answer within the time limit).
.PARAMETER Name
    Host name, IPv4 address or IPv6 address, as accepted by Test-HeadStartAddress.
.PARAMETER TimeoutSeconds
    How long to wait for the lookup, 1 to 60 seconds: the ConnectTimeoutSeconds setting.
.EXAMPLE
    Resolve-HeadStartHostName -Name 'host01.example.test' -TimeoutSeconds 5

    Returns the IP addresses of host01.example.test, or writes an error after at most 5 seconds.
.EXAMPLE
    try {
        $addresses = Resolve-HeadStartHostName -Name 'host01.example.test' -TimeoutSeconds 5 -ErrorAction Stop
    } catch {
        $reason = $_.Exception.Message
    }

    Turns a failed lookup into an exception, so the caller can keep its message as the reason.
#>
function Resolve-HeadStartHostName {
    [CmdletBinding()]
    [OutputType([System.Net.IPAddress])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ Test-HeadStartAddress -Address $_ }, ErrorMessage = "'{0}' is not a valid IPv4 address, IPv6 address or host name.")]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$TimeoutSeconds
    )

    $lookup = Invoke-HeadStartHostNameLookup -Name $Name

    try {
        # True when the lookup finished in time, false when the time limit passed first.
        $finished = $lookup.Wait([timespan]::FromSeconds($TimeoutSeconds))
    } catch {
        # A failed lookup throws when waited for. The exception is wrapped twice (by .NET and by
        # PowerShell); GetBaseException() returns the original one, such as "No such host is known."
        $cause = $_.Exception.GetBaseException().Message.TrimEnd('.')
        $notResolved = @{
            Message      = "Host name '$Name' could not be resolved: $cause. Check the spelling in the host list and the DNS settings of this computer."
            ErrorId      = 'HeadStartNameNotResolved'
            Category     = 'ObjectNotFound'
            TargetObject = $Name
        }
        Write-Error @notResolved
        return
    }

    if (-not $finished) {
        $timedOut = @{
            Message      = "Host name '$Name' was not resolved within $TimeoutSeconds second(s). Check the DNS server of this computer, or raise ConnectTimeoutSeconds in the configuration."
            ErrorId      = 'HeadStartNameLookupTimedOut'
            Category     = 'OperationTimeout'
            TargetObject = $Name
        }
        Write-Error @timedOut
        return
    }

    $addresses = $lookup.Result
    if ($addresses.Count -eq 0) {
        $noAddresses = @{
            Message      = "Host name '$Name' resolved to no IP addresses. Check the DNS record of the host."
            ErrorId      = 'HeadStartNameNotResolved'
            Category     = 'ObjectNotFound'
            TargetObject = $Name
        }
        Write-Error @noAddresses
        return
    }

    $addresses
}
