<#
.SYNOPSIS
    Returns the KEV factor of a finding: 1 on the CISA KEV catalog, 0 not on it, 0.5 unknown.
.DESCRIPTION
    The KEV factor K is one of the factors of the score. It says whether the CVE of the finding
    is actively exploited, according to the CISA Known Exploited Vulnerabilities catalog: OnKev
    Yes gives 1, No gives 0 and Unknown gives 0.5. Unknown counts half, never 0: a catalog that
    could not be checked does not make a vulnerability safe. A finding without a CVE has OnKev
    Unknown, so it also gets 0.5.

    Like every factor, it takes the finding and the settings, and returns a number from 0 to 1.
    This factor needs no setting. Only a Vulnerable finding is accepted: a NotAssessed finding
    is refused, because it is not scored. A finding with an OnKev other than Yes, No or Unknown
    is refused too, instead of being guessed.
.PARAMETER Finding
    The HeadStart.Finding to rate, with status Vulnerable.
.PARAMETER Config
    The HeadStart.Config, as Import-HeadStartConfig returns it. Not used by this factor; every
    factor takes it, so all factors are called the same way.
.EXAMPLE
    Get-HeadStartKevFactor -Finding $finding -Config (Import-HeadStartConfig)

    Returns 1 for a finding with OnKev Yes, and 0.5 for a finding with OnKev Unknown.
#>
function Get-HeadStartKevFactor {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Config', Justification = 'Every ranking factor takes the same parameters so the score can call them all the same way; this factor needs no setting.')]
    [CmdletBinding()]
    [OutputType([double])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -eq 'Vulnerable' }, ErrorMessage = 'The finding has status NotAssessed, so it is not scored: only a Vulnerable finding has a KEV factor.')]
        # Only text is a KEV status: -in turns any other object into text before comparing, so an
        # object whose text is 'Yes' would pass. The set check is not case-sensitive, like the
        # factory's. A NotAssessed finding has no OnKev; the check above refuses it, whichever of
        # the two checks runs first.
        [ValidateScript({ $_.Status -ne 'Vulnerable' -or ($_.OnKev -is [string] -and $_.OnKev -in @('Yes', 'No', 'Unknown')) }, ErrorMessage = 'The finding has an OnKev that is not a KEV status: OnKev must be Yes, No or Unknown.')]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject]$Finding,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Config')]
        [PSCustomObject]$Config
    )

    # Every KEV status and its factor. Unknown counts half, never 0.
    $factorByOnKev = @{ Yes = 1.0; No = 0.0; Unknown = 0.5 }
    $factorByOnKev[$Finding.OnKev]
}
