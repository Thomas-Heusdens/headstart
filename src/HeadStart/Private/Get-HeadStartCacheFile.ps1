<#
.SYNOPSIS
    Returns the path of the cache file for one request to a data source.
.DESCRIPTION
    Every answer of a data source is saved in its own file: <CachePath>/<Source>/<name>.json.
    The name is the SHA-256 hash of the method, the address and the body of the request, as 64
    lowercase hex characters. The same request always gives the same file; another method,
    address, query or body gives another file.

    The hash keeps the file name short, the same length for every request and free of
    characters that a file name may not hold, and no request data appears in the name. The
    method and the host name are case-insensitive in HTTP, so their case does not change the
    name.

    The function only builds the path: it creates no folder and reads or writes no file. A
    relative CachePath is read from the current location.
.PARAMETER CachePath
    The cache folder, absolute or relative to the current location.
.PARAMETER Source
    The name of the data source, such as OSV: 1 to 32 letters and digits, so it is always one
    folder name inside the cache folder.
.PARAMETER Method
    The HTTP method of the request: Get or Post.
.PARAMETER Uri
    The absolute https address of the request, query included.
.PARAMETER Body
    The body of a POST request. Leave it out for a request without a body.
.EXAMPLE
    Get-HeadStartCacheFile -CachePath 'cache' -Source 'OSV' -Method Get -Uri 'https://api.example.test/v1/vulns/DSA-5514-1'

    Returns <current location>\cache\OSV\ followed by 64 hex characters and .json.
#>
function Get-HeadStartCacheFile {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CachePath,

        [Parameter(Mandatory)]
        [ValidatePattern('\A[A-Za-z0-9]{1,32}\z', ErrorMessage = "'{0}' is not a valid source name: use 1 to 32 letters and digits.")]
        [string]$Source,

        [Parameter(Mandatory)]
        [ValidateSet('Get', 'Post')]
        [string]$Method,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address.")]
        [uri]$Uri,

        [Parameter()]
        [AllowEmptyString()]
        [string]$Body = ''
    )

    # AbsoluteUri writes the host name in lowercase; the method is written in uppercase.
    $request = '{0}{1}{2}{1}{3}' -f $Method.ToUpperInvariant(), "`n", $Uri.AbsoluteUri, $Body
    $hash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($request))
    $fileName = [System.Convert]::ToHexStringLower($hash) + '.json'

    # Resolves a relative path from the current PowerShell location, like LogPath.
    $folder = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($CachePath)
    Join-Path -Path $folder -ChildPath $Source -AdditionalChildPath $fileName
}
