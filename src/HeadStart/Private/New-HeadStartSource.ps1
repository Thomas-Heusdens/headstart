<#
.SYNOPSIS
    Creates a HeadStart.Source object.
.DESCRIPTION
    Builds the standard object for the state of one data source (such as OSV, NVD or KEV) in a
    run: whether its data is fresh, comes from an expired cache, or is missing, and how old it
    is. The report uses it to show the age of the data and why a source was not used live.

    RetrievedAt is the time the oldest data used from the source was fetched. The age of the
    data is computed from it and the start of the run, not from the current time, so the same
    run always gives the same report.
.PARAMETER Name
    Short name of the data source, for example OSV, NVD or KEV.
.PARAMETER Status
    Fresh (fetched in this run, or from a cache that has not expired), Stale (an expired cache
    was used because the source could not be reached) or Unavailable (no data from this source).
.PARAMETER RetrievedAt
    When the oldest data used from the source was fetched. Required for Fresh and Stale, not
    allowed for Unavailable. A DateTime is converted to a DateTimeOffset.
.PARAMETER Reason
    Why live data was not used. Required for Stale and Unavailable, not allowed for Fresh.
.EXAMPLE
    New-HeadStartSource -Name 'NVD' -Status 'Fresh' -RetrievedAt (Get-Date)

    Creates a Fresh source for the NVD, retrieved now.
.EXAMPLE
    New-HeadStartSource -Name 'OSV' -Status 'Unavailable' -Reason 'HTTP 503 after 3 attempts; no cache.'

    Creates an Unavailable source for OSV with the reason.
#>
function New-HeadStartSource {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only; changes no system state.')]
    [CmdletBinding()]
    [OutputType('HeadStart.Source')]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('Fresh', 'Stale', 'Unavailable')]
        [string]$Status,

        [ValidateNotNull()]
        [Nullable[DateTimeOffset]]$RetrievedAt,

        [ValidateNotNullOrEmpty()]
        [string]$Reason
    )

    $hasTime = $PSBoundParameters.ContainsKey('RetrievedAt')
    $hasReason = $PSBoundParameters.ContainsKey('Reason')
    $hasData = $Status -ne 'Unavailable'

    if ($hasData -and -not $hasTime) {
        throw "Source '$Name' has status '$Status', which needs RetrievedAt."
    }
    if (-not $hasData -and $hasTime) {
        throw "Source '$Name' has status '$Status', which cannot have RetrievedAt."
    }
    if ($Status -ne 'Fresh' -and -not $hasReason) {
        throw "Source '$Name' has status '$Status', which needs a reason."
    }
    if ($Status -eq 'Fresh' -and $hasReason) {
        throw "Source '$Name' has status '$Status', which cannot have a reason."
    }

    [PSCustomObject]@{
        PSTypeName  = 'HeadStart.Source'
        Name        = $Name
        Status      = $Status
        RetrievedAt = $RetrievedAt
        Reason      = if ($hasReason) { $Reason } else { $null }
    }
}
