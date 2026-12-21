<#
.SYNOPSIS
    Writes the action list of a run as a piece of HTML.
.DESCRIPTION
    Returns one <section> with two numbered lists, both in the order of the actions given: the
    updates to install, and the source packages without a patch. Every action shows:
    - the source package, its ecosystem and, for an update, the version to install;
    - its most urgent vulnerability, with the explanation of the score;
    - the vulnerabilities that are actively exploited (CISA KEV);
    - the installed packages, the hosts and the vulnerabilities. The hosts and vulnerabilities
      can be long lists, so they are folded away with <details>, which needs no script.

    "No patch yet" is only said of a CVE. For a vulnerability without a CVE the text is "No fix
    known", because its record may not have been readable.

    All text from outside HeadStart is HTML-encoded.
.PARAMETER Action
    The HeadStart.Action objects, as Get-HeadStartActionList returns them. May be empty.
.EXAMPLE
    $html = ConvertTo-HeadStartHtmlActionList -Action $result.Actions

    Returns the action list as text that starts with <section id="actions">.
#>
function ConvertTo-HeadStartHtmlActionList {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Action')]
        [object[]]$Action
    )

    # One element with encoded text. All text goes through here, so none is left unencoded.
    $element = {
        param([string]$Tag, [string]$Text)
        "<$Tag>$([System.Net.WebUtility]::HtmlEncode($Text))</$Tag>"
    }

    $updates = [System.Collections.Generic.List[string]]::new()
    $noPatch = [System.Collections.Generic.List[string]]::new()

    foreach ($item in $Action) {
        $ids = @($item.Cves) + @($item.OtherIds)
        $idCount = if ($ids.Count -eq 1) { '1 vulnerability' } else { "$($ids.Count) vulnerabilities" }

        if ($item.Type -eq 'Update') {
            $lines = $updates
            $title = "Update $($item.SourceName) to version $($item.TargetVersion) ($($item.Ecosystem))"
            $idTitle = "Closes $idCount"
        } else {
            $lines = $noPatch
            $title = "$($item.SourceName) ($($item.Ecosystem))"
            $idTitle = $idCount
        }
        $lines.Add('<li>')
        $lines.Add((& $element 'h4' $title))

        # The score of an action is the highest score of its findings: that finding explains it.
        $top = $item.Findings.Where({ $_.Score -eq $item.Score }, 'First')[0]
        $topId = if ($null -ne $top.Cve) { $top.Cve } else { $top.OsvIds -join ', ' }
        $lines.Add((& $element 'p' "Most urgent: $topId. $($top.Explanation)"))

        if ($item.Type -eq 'NoPatch') {
            if ($item.Cves.Count -gt 0) {
                $what = if ($item.Cves.Count -eq 1) { $item.Cves[0] } else { "$($item.Cves.Count) CVEs" }
                $lines.Add((& $element 'p' "No patch yet for $what, reduce the risk another way."))
            }
            if ($item.OtherIds.Count -gt 0) {
                $what = if ($item.OtherIds.Count -eq 1) { $item.OtherIds[0] } else { "$($item.OtherIds.Count) vulnerabilities without a CVE" }
                $lines.Add((& $element 'p' "No fix known for $what, reduce the risk another way."))
            }
        }

        # KevCves is $null when KEV was not checked for every CVE, and empty when none is on it.
        if ($item.KevCves.Count -gt 0) {
            $lines.Add((& $element 'p' "Actively exploited (CISA KEV): $($item.KevCves -join ', ')."))
        } elseif ($null -eq $item.KevCves -and $item.Cves.Count -gt 0) {
            $lines.Add((& $element 'p' 'Not every CVE was checked against the CISA KEV catalog.'))
        }
        $lines.Add((& $element 'p' "Installed packages: $($item.PackageNames -join ', ')."))

        # The port is always shown: two hosts can have the same address with another port.
        $hostNames = foreach ($target in $item.Hosts) {
            $address = if ($target.Address.Contains(':')) { "[$($target.Address)]" } else { $target.Address }
            "${address}:$($target.Port)"
        }
        $hostTitle = if ($item.Hosts.Count -eq 1) { 'On 1 host' } else { "On $($item.Hosts.Count) hosts" }
        $lines.Add("<details>$(& $element 'summary' $hostTitle)$(& $element 'p' ($hostNames -join ', '))</details>")
        $lines.Add("<details>$(& $element 'summary' $idTitle)$(& $element 'p' ($ids -join ', '))</details>")
        $lines.Add('</li>')
    }

    $html = [System.Collections.Generic.List[string]]::new()
    $html.Add('<section id="actions">')
    $html.Add('<h2>Action list</h2>')
    $html.Add('<h3>Updates to install</h3>')
    if ($updates.Count -gt 0) {
        $html.Add('<ol>')
        $html.AddRange($updates)
        $html.Add('</ol>')
    } else {
        $html.Add('<p>No update to install was found.</p>')
    }
    $html.Add('<h3>No patch yet</h3>')
    if ($noPatch.Count -gt 0) {
        $html.Add('<ol>')
        $html.AddRange($noPatch)
        $html.Add('</ol>')
    } else {
        $html.Add('<p>No vulnerability without a patch was found.</p>')
    }
    $html.Add('</section>')

    # Always a line feed, also on Windows, so the text is the same on every computer.
    $html -join "`n"
}
