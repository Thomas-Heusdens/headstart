<#
.SYNOPSIS
    Tests whether a text is a valid host address: an IPv4 address, an IPv6 address or a host name.
.DESCRIPTION
    Returns $true when the address is one of:
    - an IPv4 address of four numbers from 0 to 255, without leading zeros (010 would be read as
      octal by some tools, so 010.0.0.1 could reach another host);
    - an IPv6 address, without brackets, port or zone (such as %eth0);
    - a host name: labels of letters, digits and hyphens, separated by dots, each 1 to 63
      characters, not starting or ending with a hyphen, at most 255 characters in total, and the
      last label not only digits (so 192.0.2 is not taken for a name).

    Everything else returns $false. The address is passed to ssh, so this check also makes sure
    it can never be read as an ssh option (-o...), a user (user@host) or a port (host:22), and
    that it holds no spaces, semicolons or line breaks.
.PARAMETER Address
    The text to test. An empty string returns $false.
.EXAMPLE
    Test-HeadStartAddress -Address 'host01.example.test'

    Returns $true.
.EXAMPLE
    Test-HeadStartAddress -Address '-oProxyCommand=calc'

    Returns $false: a host name cannot start with a hyphen.
#>
function Test-HeadStartAddress {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Address
    )

    # \A and \z match only the very start and end of the text; $ would also match before a
    # final line break, so "192.0.2.10`n" would pass.
    $ipv4Number = '(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    $ipv4Pattern = "\A$ipv4Number(\.$ipv4Number){3}\z"
    if ($Address -match $ipv4Pattern) {
        return $true
    }

    # IPv6: only hexadecimal digits, colons and dots (for an IPv4 part), then .NET decides
    # whether it is a valid IPv6 address. The character check keeps out brackets and zones.
    if ($Address -match '\A[0-9A-Fa-f:.]+\z' -and $Address.Contains(':')) {
        $parsed = $null
        return [System.Net.IPAddress]::TryParse($Address, [ref]$parsed) -and
        $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6
    }

    $label = '[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    $hostNamePattern = "\A$label(\.$label)*\z"
    $lastLabel = $Address.Split('.')[-1]

    $Address.Length -le 255 -and $Address -match $hostNamePattern -and $lastLabel -notmatch '\A[0-9]+\z'
}
