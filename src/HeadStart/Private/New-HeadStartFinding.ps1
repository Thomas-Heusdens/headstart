<#
.SYNOPSIS
    Creates a HeadStart.Finding object.
.DESCRIPTION
    Builds the standard object for one result of the vulnerability lookup for one package:
    either one vulnerability that affects the package (status Vulnerable) or the fact that the
    package could not be assessed (status NotAssessed, with an explanation of why). A Vulnerable
    finding is normally about one CVE; it has no CVE when its OSV record names none or could not
    be fetched, and then the record ID in OsvIds says which vulnerability it is.

    Missing data is never treated as safe. Fields that are not known stay $null: no CVSS score
    means "not scored", never 0. A Vulnerable finding whose KEV status was not given has OnKev
    Unknown. Score and Explanation stay $null until the finding is ranked.

    The finding keeps a reference to its HeadStart.Package object, not a copy.
.PARAMETER Package
    The HeadStart.Package object the finding is about.
.PARAMETER Status
    Vulnerable (a vulnerability affects the package) or NotAssessed (the package could not be
    looked up).
.PARAMETER Cve
    The CVE identifier, for example CVE-2023-4911. Optional for Vulnerable, not allowed for
    NotAssessed.
.PARAMETER OsvIds
    The OSV record identifiers that report this CVE for the package, for example DSA-5514-1.
    Required for Vulnerable, not allowed for NotAssessed.
.PARAMETER FixedVersion
    The first package version that fixes the CVE, if the data source names one.
.PARAMETER Cvss
    The CVSS base score, from 0.0 to 10.0. Only together with CvssVersion.
.PARAMETER CvssVersion
    The CVSS version of the score: 2.0, 3.0, 3.1 or 4.0. Only together with Cvss.
.PARAMETER OnKev
    Whether the CVE is in the CISA Known Exploited Vulnerabilities catalog: Yes, No or Unknown.
    A Vulnerable finding without this parameter gets Unknown.
.PARAMETER Score
    The priority score, from 0 to 100. Needs an explanation.
.PARAMETER Explanation
    Why the finding has its score, or why the package was not assessed.
.EXAMPLE
    $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
    $package = New-HeadStartPackage -TargetHost $targetHost -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
    New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1'

    Creates a Vulnerable finding for libc6 with OnKev Unknown and no CVSS score.
.EXAMPLE
    New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'

    Creates a NotAssessed finding for the same package.
.EXAMPLE
    New-HeadStartFinding -Package $package -Status 'Vulnerable' -OsvIds 'DLA-4213-1'

    Creates a Vulnerable finding without a CVE, for an OSV record that names none.
#>
function New-HeadStartFinding {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only; changes no system state.')]
    [CmdletBinding()]
    [OutputType('HeadStart.Finding')]
    param (
        [Parameter(Mandatory)]
        [PSTypeName('HeadStart.Package')]
        [PSCustomObject]$Package,

        [Parameter(Mandatory)]
        [ValidateSet('Vulnerable', 'NotAssessed')]
        [string]$Status,

        [ValidatePattern('^CVE-\d{4}-\d{4,}$')]
        [string]$Cve,

        [ValidateNotNullOrEmpty()]
        [string[]]$OsvIds,

        [ValidateNotNullOrEmpty()]
        [string]$FixedVersion,

        # Double bounds: with int bounds the value is rounded to an int first, so 10.1 would pass.
        [ValidateNotNull()]
        [ValidateRange(0.0, 10.0)]
        [Nullable[double]]$Cvss,

        [ValidateSet('2.0', '3.0', '3.1', '4.0')]
        [string]$CvssVersion,

        [ValidateSet('Yes', 'No', 'Unknown')]
        [string]$OnKev,

        [ValidateNotNull()]
        [ValidateRange(0.0, 100.0)]
        [Nullable[double]]$Score,

        [ValidateNotNullOrEmpty()]
        [string]$Explanation
    )

    $prefix = "Finding for package '$($Package.Name)' on '$($Package.Host.Address)':"
    $given = $PSBoundParameters

    if ($Status -eq 'Vulnerable') {
        # The OSV records are always known; a CVE is not, when the record names none.
        if (-not $given.ContainsKey('OsvIds')) {
            throw "$prefix status 'Vulnerable' needs OsvIds."
        }
    } else {
        foreach ($name in @('Cve', 'OsvIds', 'FixedVersion', 'Cvss', 'CvssVersion', 'OnKev', 'Score')) {
            if ($given.ContainsKey($name)) {
                throw "$prefix status 'NotAssessed' cannot have $name."
            }
        }
        if (-not $given.ContainsKey('Explanation')) {
            throw "$prefix status 'NotAssessed' needs an explanation."
        }
    }

    if ($given.ContainsKey('Cvss') -ne $given.ContainsKey('CvssVersion')) {
        throw "$prefix Cvss and CvssVersion must be given together."
    }
    if ($given.ContainsKey('Score') -and -not $given.ContainsKey('Explanation')) {
        throw "$prefix a score needs an explanation."
    }

    $finding = [PSCustomObject]@{
        PSTypeName   = 'HeadStart.Finding'
        Package      = $Package
        Status       = $Status
        Cve          = $null
        OsvIds       = $null
        FixedVersion = $null
        Cvss         = $null
        CvssVersion  = $null
        OnKev        = $null
        Score        = $null
        Explanation  = $null
    }

    # Optional fields: only the ones that were passed get a value; the rest stay $null.
    foreach ($name in @('Cve', 'OsvIds', 'FixedVersion', 'Cvss', 'CvssVersion', 'OnKev', 'Score', 'Explanation')) {
        if ($given.ContainsKey($name)) {
            $finding.$name = $given[$name]
        }
    }

    # A Vulnerable finding without a KEV result is Unknown, never No.
    if ($Status -eq 'Vulnerable' -and -not $given.ContainsKey('OnKev')) {
        $finding.OnKev = 'Unknown'
    }

    $finding
}
