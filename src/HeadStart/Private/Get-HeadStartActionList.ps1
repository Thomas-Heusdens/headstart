<#
.SYNOPSIS
    Groups the findings of all hosts into one list of actions, in order of priority.
.DESCRIPTION
    Puts the Vulnerable findings of the same ecosystem and source package together, across all
    hosts, and makes one HeadStart.Action of each group with New-HeadStartAction. Findings with a
    fixed version give an Update action to the highest of those versions, by the version rules of
    Debian: installing it closes every CVE in the action. Findings without one give a separate
    NoPatch action, so an update never claims to close a CVE that has no fix.

    The action with the highest score comes first. With the same score, the action for the most
    hosts comes first, then the order is by source package, ecosystem and type (Update before
    NoPatch). Text is compared in ordinal order, so the list does not depend on the language
    settings of the computer.

    NotAssessed findings are left out, because nothing is known to update. A Vulnerable finding
    without a score, or on a host without an ecosystem, is refused.
.PARAMETER Finding
    The scored HeadStart.Finding objects. May be empty.
.EXAMPLE
    $actions = Get-HeadStartActionList -Finding $ranking
    $actions | Select-Object -First 10 -Property Score, Type, SourceName, TargetVersion

    Shows the ten actions to take first.
#>
function Get-HeadStartActionList {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[psobject]])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [ValidateScript({ $_.Status -ne 'Vulnerable' -or $null -ne $_.Score }, ErrorMessage = 'A Vulnerable finding has no score, so its action cannot be ranked. Score the findings first with Invoke-HeadStartEnrichment.')]
        [ValidateScript({ $_.Status -ne 'Vulnerable' -or -not [string]::IsNullOrEmpty($_.Package.Host.Ecosystem) }, ErrorMessage = 'A finding is on a host that has no OSV ecosystem, so it cannot be put in an action.')]
        [PSTypeName('HeadStart.Finding')]
        [object[]]$Finding
    )

    # One group per ecosystem, source package and type. A tab separates the parts; none of them
    # ever holds one.
    $groups = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)
    foreach ($item in $Finding) {
        if ($item.Status -ne 'Vulnerable') {
            continue
        }

        $package = $item.Package
        $hasFix = $null -ne $item.FixedVersion
        $id = $package.Host.Ecosystem, $package.SourceName, $hasFix -join "`t"

        # The indexer gives $null for a key that is not there yet.
        $group = $groups[$id]
        if ($null -eq $group) {
            $group = @{
                Findings      = [System.Collections.Generic.List[psobject]]::new()
                FixedVersions = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
            }
            $groups.Add($id, $group)
        }
        $group.Findings.Add($item)
        if ($hasFix) {
            $null = $group.FixedVersions.Add($item.FixedVersion)
        }
    }

    $actions = [System.Collections.Generic.List[psobject]]::new($groups.Count)
    $keys = [System.Collections.Generic.List[string]]::new($groups.Count)
    foreach ($group in $groups.Values) {
        $parameters = @{ Findings = $group.Findings }

        # Each different version is compared once, however many findings name it.
        $targetVersion = $null
        foreach ($version in $group.FixedVersions) {
            if ($null -eq $targetVersion -or (Compare-HeadStartDebianVersion -ReferenceVersion $version -DifferenceVersion $targetVersion) -gt 0) {
                $targetVersion = $version
            }
        }
        if ($null -ne $targetVersion) {
            $parameters['TargetVersion'] = $targetVersion
        }
        $action = New-HeadStartAction @parameters

        # One text per action that sorts in the right order, as in Get-HeadStartRanking. The score
        # and the number of hosts are turned around, so the highest comes first, and have a fixed
        # width, because as text '9' would come after '10'.
        $keys.Add((@(
                    (100 - [decimal]$action.Score).ToString('000.0', [cultureinfo]::InvariantCulture)
                    ([int]::MaxValue - $action.Hosts.Count).ToString('0000000000', [cultureinfo]::InvariantCulture)
                    $action.SourceName
                    $action.Ecosystem
                    if ($action.Type -eq 'Update') { '0' } else { '1' }
                ) -join "`t"))
        $actions.Add($action)
    }

    # Sorts the keys, and moves the actions along with their key.
    $sortedKeys = $keys.ToArray()
    $sorted = $actions.ToArray()
    [array]::Sort($sortedKeys, $sorted, [System.StringComparer]::Ordinal)

    $list = [System.Collections.Generic.List[psobject]]::new($sorted)
    Write-Verbose "Grouped $($Finding.Count) finding(s) into $($list.Count) action(s)."
    Write-Output -InputObject $list -NoEnumerate
}
