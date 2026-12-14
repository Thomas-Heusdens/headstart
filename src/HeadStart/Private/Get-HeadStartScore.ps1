<#
.SYNOPSIS
    Returns the priority score of a finding, from 0 to 100.
.DESCRIPTION
    The score is the weighted average of the ranking factors, times 100:

        100 x (wS x S + wK x K + wU x U) / (wS + wK + wU)

    S is the severity factor, K the KEV factor and U the usage factor, each from 0 to 1. The
    weights wS, wK and wU are the settings ScoreWeightSeverity, ScoreWeightKev and
    ScoreWeightUsage. Dividing by their sum keeps the score from 0 to 100 for every choice of
    weights, so only their proportion counts.

    The score is rounded to one decimal; a score exactly halfway is rounded up. It only sets the
    order of the findings: a low score never means that a vulnerability is safe.

    Only a Vulnerable finding has a score: a NotAssessed finding is refused.
.PARAMETER Finding
    The HeadStart.Finding to score, with status Vulnerable. It is not changed.
.PARAMETER Config
    The HeadStart.Config with the weights and AssumedCvss, as Import-HeadStartConfig returns it.
.EXAMPLE
    Get-HeadStartScore -Finding $finding -Config (Import-HeadStartConfig)

    Returns 79 for a finding with CVSS 7.8 that is on the CISA KEV catalog, in a package of which
    it is not known whether it runs a service: 39 + 30 + 10.
#>
function Get-HeadStartScore {
    [CmdletBinding()]
    [OutputType([double])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -eq 'Vulnerable' }, ErrorMessage = 'The finding has status NotAssessed, so it has no score: only a Vulnerable finding is scored.')]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject]$Finding,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Config')]
        [PSCustomObject]$Config
    )

    # Every factor function with the setting that holds its weight.
    $factors = [ordered]@{
        'Get-HeadStartSeverityFactor' = 'ScoreWeightSeverity'
        'Get-HeadStartKevFactor'      = 'ScoreWeightKev'
        'Get-HeadStartUsageFactor'    = 'ScoreWeightUsage'
    }

    # Calculated as a decimal, which is exact for these values. In double, a score that is
    # exactly 34.95 can become 34.949999999999996 and be rounded down to 34.9.
    [decimal]$weightedSum = 0
    [decimal]$weightSum = 0
    foreach ($function in $factors.Keys) {
        $factor = [decimal](& $function -Finding $Finding -Config $Config)
        $weight = [decimal]$Config.($factors[$function])
        $weightedSum += $weight * $factor
        $weightSum += $weight
    }

    # Import-HeadStartConfig refuses weights that are all 0, so the sum is never 0 here.
    $score = 100 * $weightedSum / $weightSum
    [double][Math]::Round($score, 1, [System.MidpointRounding]::AwayFromZero)
}
