<#
.SYNOPSIS
    Returns the usage factor of a finding: 1 when its package runs a service, 0 when not, 0.5
    unknown.
.DESCRIPTION
    The usage factor U is one of the factors of the score. It says whether the vulnerable
    package is in use: a Running of Yes on the package of the finding gives 1, No gives 0 and
    Unknown gives 0.5. Unknown counts half, never 0: a host that could not say which services
    run does not make a vulnerability safe.

    Yes means that the package owns the program of a running service. A library that a service
    loads has Running No, so it gets 0; the severity and KEV factors still count for it.

    Like every factor, it takes the finding and the settings, and returns a number from 0 to 1.
    This factor needs no setting. Only a Vulnerable finding is accepted: a NotAssessed finding
    is refused, because it is not scored. A package with a Running other than Yes, No or Unknown
    is refused too, instead of being guessed.
.PARAMETER Finding
    The HeadStart.Finding to rate, with status Vulnerable.
.PARAMETER Config
    The HeadStart.Config, as Import-HeadStartConfig returns it. Not used by this factor; every
    factor takes it, so all factors are called the same way.
.EXAMPLE
    Get-HeadStartUsageFactor -Finding $finding -Config (Import-HeadStartConfig)

    Returns 1 for a finding in a package with Running Yes, and 0.5 with Running Unknown.
#>
function Get-HeadStartUsageFactor {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Config', Justification = 'Every ranking factor takes the same parameters so the score can call them all the same way; this factor needs no setting.')]
    [CmdletBinding()]
    [OutputType([double])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -eq 'Vulnerable' }, ErrorMessage = 'The finding has status NotAssessed, so it is not scored: only a Vulnerable finding has a usage factor.')]
        # Only text is a Running value: -in turns any other object into text before comparing, so
        # an object whose text is 'Yes' would pass. The set check is not case-sensitive, like the
        # factory's.
        [ValidateScript({ $_.Package.Running -is [string] -and $_.Package.Running -in @('Yes', 'No', 'Unknown') }, ErrorMessage = 'The package of the finding has an invalid Running value: Running must be Yes, No or Unknown.')]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject]$Finding,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Config')]
        [PSCustomObject]$Config
    )

    # Every Running value and its factor. Unknown counts half, never 0.
    $factorByRunning = @{ Yes = 1.0; No = 0.0; Unknown = 0.5 }
    $factorByRunning[$Finding.Package.Running]
}
