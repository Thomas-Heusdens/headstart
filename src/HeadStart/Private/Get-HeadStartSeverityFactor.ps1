<#
.SYNOPSIS
    Returns the severity factor of a finding: its CVSS score / 10, from 0 to 1.
.DESCRIPTION
    The severity factor S is one of the factors of the score. It is the CVSS score of the
    finding divided by 10. A finding without a CVSS score (not scored) gets the AssumedCvss
    setting instead, never 0: a missing score does not make a vulnerability safe.

    Like every factor, it takes the finding and the settings, and returns a number from 0 to 1.
    Only a Vulnerable finding has a severity: a NotAssessed finding is refused, because it is
    not scored.
.PARAMETER Finding
    The HeadStart.Finding to rate, with status Vulnerable.
.PARAMETER Config
    The HeadStart.Config with the AssumedCvss setting, as Import-HeadStartConfig returns it.
.EXAMPLE
    Get-HeadStartSeverityFactor -Finding $finding -Config (Import-HeadStartConfig)

    Returns 0.78 for a finding with CVSS 7.8, and 0.7 for a finding without a CVSS score.
#>
function Get-HeadStartSeverityFactor {
    [CmdletBinding()]
    [OutputType([double])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -eq 'Vulnerable' }, ErrorMessage = 'The finding has status NotAssessed, so it is not scored: only a Vulnerable finding has a severity.')]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject]$Finding,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Config')]
        [PSCustomObject]$Config
    )

    # $null is not scored; 0.0 is a real score and stays 0.
    $cvss = if ($null -eq $Finding.Cvss) { $Config.AssumedCvss } else { $Finding.Cvss }

    # Divided as a decimal: in double, 4.6 / 10 gives 0.45999999999999996. A CVSS score has one
    # decimal, so the decimal division is exact and 4.6 gives 0.46.
    [double]([decimal]$cvss / 10)
}
