<#
.SYNOPSIS
    Adds the CVSS score, the KEV status, the priority score and its explanation to the findings.
.DESCRIPTION
    Turns the findings of the matching step into scored findings, in three steps:
    1. Collect the CVEs of the Vulnerable findings, each once, however many hosts have them.
    2. Ask the NVD for their CVSS scores (Get-HeadStartNvdCvss, with the API key from the vault
       when there is one) and read the CISA KEV catalog (Get-HeadStartKevCatalog).
    3. Make a new finding for every Vulnerable finding, with the CVSS score, the KEV status, the
       score (Get-HeadStartScore) and the explanation (Get-HeadStartScoreExplanation).

    Missing data never counts as safe. A CVE without a CVSS score keeps Cvss $null and is ranked
    with the AssumedCvss setting. When the KEV catalog is not known, or a finding has no CVE,
    OnKev is Unknown, never No. A source that cannot be reached does not stop the run: every
    Vulnerable finding still gets a score, and the explanation says what is missing.

    The findings that were given are not changed. A NotAssessed finding has no score and is
    passed on as it is.

    The result is one hashtable with Findings (a List, in the order they were given) and Sources
    (a List with the HeadStart.Source of the NVD and of KEV). When no finding has a CVE, the
    vault is not read, no source is asked and Sources is empty.
.PARAMETER Finding
    The HeadStart.Finding objects, as Invoke-HeadStartOsvMatching returns them. May be empty.
.PARAMETER Config
    The HeadStart.Config, as Import-HeadStartConfig returns it: the addresses of the sources, the
    cache and HTTP settings, the name of the API key secret, AssumedCvss and the score weights.
.EXAMPLE
    $enriched = Invoke-HeadStartEnrichment -Finding $matching.Findings -Config (Import-HeadStartConfig)
    $enriched.Findings | Sort-Object -Property Score -Descending | Select-Object -First 5 -Property Cve, Score, Explanation

    Scores the findings and shows the five with the highest score. $enriched.Sources is the state
    of the NVD and of the KEV catalog.
#>
function Invoke-HeadStartEnrichment {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Finding')]
        [object[]]$Finding,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Config')]
        [PSCustomObject]$Config
    )

    # Step 1: every CVE once. A finding without a CVE has nothing to look up.
    $cveIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($item in $Finding) {
        if ($item.Status -eq 'Vulnerable' -and $item.Cve) {
            $null = $cveIds.Add($item.Cve)
        }
    }

    # Step 2: the CVSS scores and the KEV catalog.
    $sources = [System.Collections.Generic.List[psobject]]::new()
    $nvd = $null
    $kev = $null
    if ($cveIds.Count -gt 0) {
        $http = @{
            CachePath           = $Config.CachePath
            CacheMaxAgeHours    = $Config.CacheMaxAgeHours
            TimeoutSeconds      = $Config.HttpTimeoutSeconds
            MaxAttempts         = $Config.HttpMaxAttempts
            RetryDelaySeconds   = $Config.HttpRetryDelaySeconds
            MaxRetryWaitSeconds = $Config.HttpMaxRetryWaitSeconds
        }

        $access = Get-HeadStartNvdAccess -SecretName $Config.NvdApiKeySecretName -IntervalMilliseconds $Config.NvdIntervalMilliseconds -ApiKeyIntervalMilliseconds $Config.NvdApiKeyIntervalMilliseconds
        $nvdRequest = @{
            CveId                       = [string[]]@($cveIds)
            ApiUrl                      = $Config.NvdApiUrl
            BatchSize                   = $Config.NvdBatchSize
            MinimumIntervalMilliseconds = $access.MinimumIntervalMilliseconds
        }
        if ($null -ne $access.ApiKey) {
            $nvdRequest['ApiKey'] = $access.ApiKey
        }

        Write-Verbose "Looking up $($cveIds.Count) CVE(s) in the NVD and the CISA KEV catalog."
        $nvd = Get-HeadStartNvdCvss @nvdRequest @http
        $kev = Get-HeadStartKevCatalog -Url $Config.KevCatalogUrl @http
        $sources.Add($nvd.Source)
        $sources.Add($kev.Source)
    }

    # Step 3: a new finding for every Vulnerable one, in the same order.
    $findings = [System.Collections.Generic.List[psobject]]::new($Finding.Count)
    foreach ($item in $Finding) {
        if ($item.Status -ne 'Vulnerable') {
            $findings.Add($item)
            continue
        }

        $parameters = @{ Package = $item.Package; Status = 'Vulnerable'; OsvIds = $item.OsvIds; OnKev = 'Unknown' }
        if ($null -ne $item.FixedVersion) {
            $parameters['FixedVersion'] = $item.FixedVersion
        }
        $explain = @{}
        if ($item.Cve) {
            $nvdScore = $nvd.Scores[$item.Cve]
            $explain['NvdScore'] = $nvdScore
            $parameters['Cve'] = $item.Cve
            if ($null -ne $nvdScore.Cvss) {
                $parameters['Cvss'] = $nvdScore.Cvss
                $parameters['CvssVersion'] = $nvdScore.CvssVersion
            }
            # $null is a catalog that is not known: OnKev then stays Unknown.
            if ($null -ne $kev.CveIds) {
                $parameters['OnKev'] = if ($kev.CveIds.Contains($item.Cve)) { 'Yes' } else { 'No' }
            }
        }

        # The score needs a finding with its CVSS score and KEV status; the final finding needs
        # the score. So the finding is made twice, both times with the checks of the factory.
        $unscored = New-HeadStartFinding @parameters
        $score = Get-HeadStartScore -Finding $unscored -Config $Config
        $explanation = Get-HeadStartScoreExplanation -Finding $unscored -Config $Config -Score $score @explain
        $findings.Add((New-HeadStartFinding @parameters -Score $score -Explanation $explanation))
    }

    Write-Verbose "Scored the Vulnerable findings among $($findings.Count) finding(s)."
    @{ Findings = $findings; Sources = $sources }
}
