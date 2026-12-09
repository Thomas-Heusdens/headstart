<#
.SYNOPSIS
    Reads one saved answer of a data source back and says whether it is still fresh.
.DESCRIPTION
    Reads a cache file written by Save-HeadStartCacheEntry and returns a hashtable with:
    Content (the answer as it arrived), RetrievedAt (when it arrived, as UTC), Age (now minus
    RetrievedAt) and IsFresh.

    IsFresh is true when the answer is younger than MaxAgeHours. An older answer is still
    returned, with IsFresh false, so the caller can use it when the data source cannot be
    reached. An answer with a time in the future (the clock was set back) has an unknown age and
    is never fresh.

    No file returns nothing. A file that cannot be read or is damaged (no JSON object, a field
    missing or of the wrong type, a time without a time zone) also returns nothing, with a
    warning that says why: the caller then asks the data source again, and the next answer
    replaces the file. The content of the file is never part of the warning.
.PARAMETER Path
    The full path of the cache file, as Get-HeadStartCacheFile returns it.
.PARAMETER MaxAgeHours
    Hours an answer stays fresh, 1 to 720.
.EXAMPLE
    Get-HeadStartCacheEntry -Path $file -MaxAgeHours 24

    Returns @{ Content = '...'; RetrievedAt = ...; Age = 02:00:00; IsFresh = $true } for an
    answer saved two hours ago.
#>
function Get-HeadStartCacheEntry {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ [System.IO.Path]::IsPathFullyQualified($_) }, ErrorMessage = "'{0}' is not a full path.")]
        [string]$Path,

        [Parameter(Mandatory)]
        [ValidateRange(1, 720)]
        [int]$MaxAgeHours
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Verbose "No cache file '$Path'."
        return
    }

    try {
        $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    } catch {
        Write-Warning "Cache file '$Path' could not be read and is not used: $($_.Exception.Message) HeadStart asks the data source again."
        return
    }

    # Fixed reasons only: a parser message could quote part of the file.
    $reason = $null
    $entry = $null
    if ([string]::IsNullOrWhiteSpace($text)) {
        $reason = 'the file is empty'
    } else {
        try {
            # DateKind String keeps RetrievedAt as text, so its format can be checked below.
            $entry = ConvertFrom-Json -InputObject $text -AsHashtable -DateKind String -ErrorAction Stop
        } catch {
            $reason = 'it is not valid JSON'
        }
    }

    $retrievedAt = [datetime]::MinValue
    if ($null -eq $reason) {
        if ($entry -isnot [System.Collections.IDictionary]) {
            $reason = 'it is not a JSON object'
        } elseif ($entry['Content'] -isnot [string]) {
            $reason = 'Content is missing or is not text'
        } elseif ($entry['RetrievedAt'] -isnot [string]) {
            $reason = 'RetrievedAt is missing or is not text'
        } elseif (-not [datetime]::TryParseExact($entry['RetrievedAt'], 'o', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$retrievedAt) -or
            $retrievedAt.Kind -eq [System.DateTimeKind]::Unspecified) {
            # Without Z or an offset, the moment the answer arrived is unknown.
            $reason = 'RetrievedAt is not an ISO 8601 time with a time zone'
        }
    }

    if ($null -ne $reason) {
        Write-Warning "Cache file '$Path' is damaged and is not used: $reason. HeadStart asks the data source again."
        return
    }

    $retrievedAt = $retrievedAt.ToUniversalTime()
    # Get-Date instead of a .NET call, so the tests can set the clock.
    $age = (Get-Date -AsUTC) - $retrievedAt

    @{
        Content     = $entry['Content']
        RetrievedAt = $retrievedAt
        Age         = $age
        IsFresh     = $age -ge [timespan]::Zero -and $age -lt [timespan]::FromHours($MaxAgeHours)
    }
}
