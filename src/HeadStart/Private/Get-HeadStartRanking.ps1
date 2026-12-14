<#
.SYNOPSIS
    Returns the findings in order of priority: the highest score first.
.DESCRIPTION
    Orders the scored findings by their score, from high to low. Findings with the same score
    are ordered by CVE ID, then by source package, host address and port, so the same findings
    always come out in the same order. Findings that are equal in all of that, such as two
    binary packages from one source package, keep the order they were given in. A finding
    without a CVE comes before the ones with a CVE and the same score.

    Text is compared in ordinal order, character by character. The order therefore does not
    depend on the language settings of the computer, as it would with Sort-Object.

    The NotAssessed findings have no score. They come after all scored findings, in the order
    they were given, so they stay visible. A Vulnerable finding without a score is refused: at
    the end of the list it would look like the least urgent one.

    The result is a List with the same finding objects. The list that was given is not changed.
.PARAMETER Finding
    The HeadStart.Finding objects, as Invoke-HeadStartEnrichment returns them. May be empty.
.EXAMPLE
    $ranking = Get-HeadStartRanking -Finding $enriched.Findings
    $ranking | Select-Object -First 10 -Property Score, Cve, Explanation

    Shows the ten findings to look at first, with the reason.
#>
function Get-HeadStartRanking {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[psobject]])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -ne 'Vulnerable' -or $null -ne $_.Score }, ErrorMessage = 'A Vulnerable finding has no score, so it cannot be ranked. Score the findings first with Invoke-HeadStartEnrichment.')]
        [PSTypeName('HeadStart.Finding')]
        [object[]]$Finding
    )

    $scored = [System.Collections.Generic.List[psobject]]::new($Finding.Count)
    $notAssessed = [System.Collections.Generic.List[psobject]]::new()
    $keys = [System.Collections.Generic.List[string]]::new($Finding.Count)

    foreach ($item in $Finding) {
        if ($item.Status -ne 'Vulnerable') {
            $notAssessed.Add($item)
            continue
        }

        # One text per finding that sorts in the right order. Numbers get a fixed width, because
        # as text '9.5' would come after '10.5'. The score is turned around (100 - score), so the
        # highest score comes first. The position comes last, so equal findings keep their order.
        # A tab separates the parts: it sorts before every visible character, so 'gcc' comes
        # before 'gcc-12'.
        $keys.Add((@(
                    (100 - [decimal]$item.Score).ToString('000.0', [cultureinfo]::InvariantCulture)
                    $item.Cve
                    $item.Package.SourceName
                    $item.Package.Host.Address
                    $item.Package.Host.Port.ToString('00000')
                    $scored.Count.ToString('000000000')
                ) -join "`t"))
        $scored.Add($item)
    }

    # Sorts the keys, and moves the findings along with their key.
    $sortedKeys = $keys.ToArray()
    $sorted = $scored.ToArray()
    [array]::Sort($sortedKeys, $sorted, [System.StringComparer]::Ordinal)

    $ranking = [System.Collections.Generic.List[psobject]]::new($Finding.Count)
    $ranking.AddRange($sorted)
    $ranking.AddRange($notAssessed)

    Write-Verbose "Ranked $($scored.Count) finding(s); $($notAssessed.Count) finding(s) without a score come last."
    Write-Output -InputObject $ranking -NoEnumerate
}
