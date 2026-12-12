<#
.SYNOPSIS
    Returns the plain-language explanation of why a finding has its score.
.DESCRIPTION
    Builds one text with a sentence for the score and one for each ranking factor, for example:

        Score 79.0. CVSS 7.8 (v3.1). On the CISA KEV catalog: actively exploited. Not known
        whether the package runs a service (counts half).

    Missing data is always named: a finding without a CVSS score says why it is not scored and
    which CVSS score it is ranked as, and an unknown KEV status or service counts half. When the
    CVSS score comes from a secondary source (not the NVD itself), the text says so, and gives
    the score of the primary source when there is one in another CVSS version.

    Numbers are always written with a point, whatever the language of the computer.

    Only a Vulnerable finding is accepted: a NotAssessed finding has no score, and already has
    an explanation of why it was not assessed.
.PARAMETER Finding
    The HeadStart.Finding to explain, with status Vulnerable. It is not changed.
.PARAMETER Config
    The HeadStart.Config with AssumedCvss, as Import-HeadStartConfig returns it.
.PARAMETER Score
    The score of the finding, from 0 to 100, as Get-HeadStartScore returns it.
.PARAMETER NvdScore
    The result of the NVD for the CVE of the finding: one value of Scores, as
    Get-HeadStartNvdCvss returns it. Required for a finding with a CVE, because only the NVD
    result says where the score comes from or why there is none. Leave it out for a finding
    without a CVE.
.EXAMPLE
    $score = Get-HeadStartScore -Finding $finding -Config $config
    Get-HeadStartScoreExplanation -Finding $finding -Config $config -Score $score -NvdScore $nvd.Scores[$finding.Cve]

    Returns the explanation of the finding, with $nvd the result of Get-HeadStartNvdCvss.
#>
function Get-HeadStartScoreExplanation {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -eq 'Vulnerable' }, ErrorMessage = 'The finding has status NotAssessed, so it has no score to explain.')]
        # Another value would have no sentence and silently disappear from the text. A NotAssessed
        # finding has no OnKev; the check above refuses it, whichever of the two checks runs first.
        [ValidateScript({ $_.Status -ne 'Vulnerable' -or ($_.OnKev -in @('Yes', 'No', 'Unknown') -and $_.Package.Running -in @('Yes', 'No', 'Unknown')) }, ErrorMessage = 'The finding cannot be explained: its OnKev and Running must be Yes, No or Unknown.')]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject]$Finding,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Config')]
        [PSCustomObject]$Config,

        [Parameter(Mandatory)]
        [ValidateRange(0.0, 100.0)]
        [double]$Score,

        [ValidateNotNull()]
        [hashtable]$NvdScore
    )

    # The NVD result must be about this finding; the wrong one would give a wrong reason.
    $hasNvdScore = $PSBoundParameters.ContainsKey('NvdScore')
    if ($Finding.Cve -and -not $hasNvdScore) {
        throw "The explanation for $($Finding.Cve) needs the NVD result of that CVE (-NvdScore)."
    }
    if ($hasNvdScore -and $NvdScore.Id -ne $Finding.Cve) {
        throw "The explanation for '$($Finding.Cve)' got the NVD result of '$($NvdScore.Id)'."
    }
    if ($hasNvdScore -and $NvdScore.Cvss -ne $Finding.Cvss) {
        throw "The explanation for $($Finding.Cve) got an NVD result with another CVSS score than the finding."
    }

    # Always a point as the decimal sign: the report reads the same on every computer.
    $culture = [cultureinfo]::InvariantCulture

    if ($null -ne $Finding.Cvss) {
        $source = "v$($Finding.CvssVersion)"
        if ($hasNvdScore -and $NvdScore.CvssSource -eq 'Secondary') {
            $source += ', from a secondary source'
            if ($null -ne $NvdScore.PrimaryCvss) {
                $source += "; the primary source gives $($NvdScore.PrimaryCvss.ToString('0.0', $culture)) in v$($NvdScore.PrimaryCvssVersion)"
            }
        }
        $severity = "CVSS $($Finding.Cvss.ToString('0.0', $culture)) ($source)."
    } else {
        if (-not $Finding.Cve) {
            $reason = 'no CVE ID'
        } elseif ($NvdScore.Status -eq 'Failed') {
            $reason = 'the NVD could not be reached'
        } else {
            $reason = 'no CVSS score in the NVD'
        }
        $severity = "Not scored: $reason, ranked as CVSS $($Config.AssumedCvss.ToString('0.0##', $culture))."
    }

    $kevText = @{
        Yes     = 'On the CISA KEV catalog: actively exploited.'
        No      = 'Not on the CISA KEV catalog.'
        Unknown = 'KEV not checked (counts half).'
    }
    $usageText = @{
        Yes     = 'Runs a service.'
        No      = 'Does not run a service.'
        Unknown = 'Not known whether the package runs a service (counts half).'
    }

    "Score $($Score.ToString('0.0', $culture)). $severity $($kevText[$Finding.OnKev]) $($usageText[$Finding.Package.Running])"
}
