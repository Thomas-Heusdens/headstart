<#
.SYNOPSIS
    Starts a host name lookup and returns the running task.
.DESCRIPTION
    Asks the name resolver of this computer for the IP addresses of a host name and returns at
    once with the task that will hold the result. An IP address is returned as it is, without a
    query. The caller decides how long to wait for the task.

    This function holds only the .NET call, so tests can replace it with a mock and never need a
    DNS server.
.PARAMETER Name
    Host name, IPv4 address or IPv6 address, as accepted by Test-HeadStartAddress.
.EXAMPLE
    $lookup = Invoke-HeadStartHostNameLookup -Name 'host01.example.test'
    $lookup.Wait([timespan]::FromSeconds(5))

    Starts the lookup and waits at most 5 seconds for it; $lookup.Result then holds the addresses.
#>
function Invoke-HeadStartHostNameLookup {
    [CmdletBinding()]
    [OutputType([System.Threading.Tasks.Task[System.Net.IPAddress[]]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ Test-HeadStartAddress -Address $_ }, ErrorMessage = "'{0}' is not a valid IPv4 address, IPv6 address or host name.")]
        [string]$Name
    )

    [System.Net.Dns]::GetHostAddressesAsync($Name)
}
