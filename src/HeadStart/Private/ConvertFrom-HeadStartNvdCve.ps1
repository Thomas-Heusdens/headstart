<#
.SYNOPSIS
    Picks one CVSS score from one CVE of an NVD answer.
.DESCRIPTION
    An NVD CVE can carry CVSS scores in four versions, each from one or more sources. A source is
    Primary (the NVD, or an organization the NVD trusts at that level) or Secondary (another
    organization). This function picks one score:

    - The version comes first: 3.1, then 3.0, then 4.0, then 2.0. The first version with a
      valid score is used.
    - Within that version, a Primary score comes before a Secondary one. When several sources of
      the same type give a score, the highest is taken, so the risk is never understated and the
      result does not depend on the order of the answer.

    When the chosen score is Secondary and a Primary source scored an older version, that Primary
    score is returned too (the first older version that has one, its highest score), so it can be
    shown next to the chosen one.

    A CVE without a valid score gets no score ($null), never 0. Entries that are not in the form
    of the NVD answer are skipped: not a dictionary, a source type other than Primary or
    Secondary, a cvssData version that does not match its list, or a base score that is not a
    number from 0 to 10. Other metrics, such as SSVC, are not read.
.PARAMETER Cve
    The cve object of one vulnerability in an NVD answer, as a hashtable made from the JSON. Its
    id must be a CVE ID.
.EXAMPLE
    $answer = $json | ConvertFrom-Json -AsHashtable -NoEnumerate
    ConvertFrom-HeadStartNvdCve -Cve $answer['vulnerabilities'][0]['cve']

    Returns @{ Id = 'CVE-2016-2781'; Cvss = 4.6; CvssVersion = '3.1'; CvssSource = 'Secondary';
    PrimaryCvss = 6.5; PrimaryCvssVersion = '3.0' } for CVE-2016-2781.
#>
function ConvertFrom-HeadStartNvdCve {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_['id'] -is [string] -and $_['id'] -cmatch '\ACVE-[0-9]{4}-[0-9]{4,}\z' }, ErrorMessage = 'The NVD CVE has no valid CVE ID: give the cve object of one vulnerability in the NVD answer.')]
        [hashtable]$Cve
    )

    $id = $Cve['id']

    # The metric lists in the order they are used, with the version their cvssData must have.
    $versions = [ordered]@{
        cvssMetricV31 = '3.1'
        cvssMetricV30 = '3.0'
        cvssMetricV40 = '4.0'
        cvssMetricV2  = '2.0'
    }

    # Per version, the highest valid score of each source type.
    $scores = [System.Collections.Generic.List[hashtable]]::new()
    $metrics = $Cve['metrics']
    if ($metrics -is [System.Collections.IDictionary]) {
        foreach ($listName in $versions.Keys) {
            $version = $versions[$listName]
            $highest = @{ Primary = $null; Secondary = $null }
            $entries = if ($metrics[$listName] -is [System.Collections.IList]) { $metrics[$listName] } else { @() }
            foreach ($entry in $entries) {
                if ($entry -isnot [System.Collections.IDictionary] -or $entry['cvssData'] -isnot [System.Collections.IDictionary]) {
                    continue
                }
                $type = $entry['type']
                $data = $entry['cvssData']
                $score = $data['baseScore']
                $typeIsValid = $type -is [string] -and ($type -ceq 'Primary' -or $type -ceq 'Secondary')
                $versionIsValid = $data['version'] -is [string] -and $data['version'] -ceq $version
                $isNumber = $score -is [double] -or $score -is [int] -or $score -is [long] -or $score -is [decimal]
                $scoreIsValid = $isNumber -and $score -ge 0 -and $score -le 10
                if (-not ($typeIsValid -and $versionIsValid -and $scoreIsValid)) {
                    Write-Verbose "NVD $($id): a CVSS $version entry is not in the documented form and is skipped."
                    continue
                }
                if ($null -eq $highest[$type] -or [double]$score -gt $highest[$type]) {
                    $highest[$type] = [double]$score
                }
            }
            $scores.Add(@{ Version = $version; Primary = $highest['Primary']; Secondary = $highest['Secondary'] })
        }
    }

    $result = @{
        Id                 = $id
        Cvss               = $null
        CvssVersion        = $null
        CvssSource         = $null
        PrimaryCvss        = $null
        PrimaryCvssVersion = $null
    }

    # The first version with a score; Primary before Secondary within it.
    $chosenIndex = -1
    for ($i = 0; $i -lt $scores.Count; $i++) {
        foreach ($type in 'Primary', 'Secondary') {
            if ($null -ne $scores[$i][$type]) {
                $result.Cvss = $scores[$i][$type]
                $result.CvssVersion = $scores[$i].Version
                $result.CvssSource = $type
                $chosenIndex = $i
                break
            }
        }
        if ($chosenIndex -ge 0) {
            break
        }
    }

    # A Secondary score is shown with the Primary score of the first older version that has one.
    if ($result.CvssSource -eq 'Secondary') {
        for ($i = $chosenIndex + 1; $i -lt $scores.Count; $i++) {
            if ($null -ne $scores[$i].Primary) {
                $result.PrimaryCvss = $scores[$i].Primary
                $result.PrimaryCvssVersion = $scores[$i].Version
                break
            }
        }
    }

    $result
}
