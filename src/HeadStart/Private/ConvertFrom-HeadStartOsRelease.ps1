<#
.SYNOPSIS
    Reads the lines of an os-release file into a hashtable of names and values.
.DESCRIPTION
    An os-release file (/etc/os-release on a Linux host) describes the operating system with one
    NAME=value line per field, such as ID=debian and VERSION_ID="12". This function returns those
    fields as a hashtable, so the caller can read $result['ID'].

    The text comes from the host and is treated as data only: it is never run as a script and
    variables in it are never expanded. Double or single quotes around a value are removed, and
    inside double quotes the escapes \" \\ \$ and \` become the plain character. Comments, blank
    lines and lines that are not NAME=value are skipped. A name that appears twice keeps its last
    value, as a shell would.
.PARAMETER Content
    The lines of the file, as ssh or Get-Content returns them, or the whole file as one text.
    Windows line endings are accepted. Empty input gives an empty hashtable.
.EXAMPLE
    ConvertFrom-HeadStartOsRelease -Content (Get-Content -Path 'tests/Fixtures/os-release/debian-12.os-release')

    Returns a hashtable with, among others, ID = 'debian' and VERSION_ID = '12'.
#>
function ConvertFrom-HeadStartOsRelease {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$Content
    )

    $fields = @{}

    # One element can hold one line or the whole file: split on every line break, \r included.
    $lines = $Content -split '[\r\n]+'

    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line.TrimStart().StartsWith('#')) {
            continue
        }

        # NAME=value, with an upper-case name; -cmatch is case-sensitive.
        # Adapted from [R44], see docs/REFERENCES.md
        if (-not ($line -cmatch '\A([A-Z][A-Z0-9_]*)=(.*)\z')) {
            Write-Verbose 'Skipped an os-release line that is not NAME=value.'
            continue
        }
        $name = $Matches[1]
        $value = $Matches[2]

        $isDoubleQuoted = $value.Length -ge 2 -and $value.StartsWith('"') -and $value.EndsWith('"')
        $isSingleQuoted = $value.Length -ge 2 -and $value.StartsWith("'") -and $value.EndsWith("'")

        if ($isDoubleQuoted) {
            # Remove the quotes, then turn \x into x for the four characters that may be escaped.
            $value = $value.Substring(1, $value.Length - 2) -replace '\\([\\"$`])', '$1'
        } elseif ($isSingleQuoted) {
            # Inside single quotes every character, a backslash too, stands for itself.
            $value = $value.Substring(1, $value.Length - 2)
        }

        $fields[$name] = $value
    }

    $fields
}
