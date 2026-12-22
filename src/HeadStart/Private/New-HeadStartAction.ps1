<#
.SYNOPSIS
    Creates a HeadStart.Action object.
.DESCRIPTION
    Builds the standard object for one entry of the action list: one update of one source
    package in one ecosystem, across every host that needs it. The caller passes the findings
    the update covers; every other field is derived from them, so an action can never
    contradict its own findings.

    An action is of type Update when a target version is given: installing that version closes
    every CVE in the action. Without a target version it is of type NoPatch: the CVEs have no
    fixed version yet, and the risk has to be reduced another way.

    The score is the highest score of the findings. KevCves lists the CVEs on the CISA KEV
    catalog; it is $null when any CVE has OnKev Unknown, or when no finding has a CVE, so
    "not checked" never reads as "none exploited".

    A finding without a CVE cannot be on the catalog, so it does not change KevCves. Its OSV
    IDs are listed in OtherIds, so the vulnerability stays visible. In a NoPatch action, such
    a finding means that no fix is known: its OSV record names none or could not be fetched.
.PARAMETER Findings
    The HeadStart.Finding objects the action covers. Every finding must be Vulnerable, have a
    score, and have the same ecosystem and source package.
.PARAMETER TargetVersion
    The source package version to install. Must be the fixed version of one of the findings,
    and every finding must have a fixed version. Leave it out for a NoPatch action, in which
    no finding may have a fixed version.
.EXAMPLE
    New-HeadStartAction -Findings $glibcFindings -TargetVersion '2.36-9+deb12u3'

    Creates an Update action for the glibc findings: install 2.36-9+deb12u3.
.EXAMPLE
    New-HeadStartAction -Findings $unfixedFindings

    Creates a NoPatch action for findings that have no fixed version.
#>
function New-HeadStartAction {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only; changes no system state.')]
    [CmdletBinding()]
    [OutputType('HeadStart.Action')]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject[]]$Findings,

        [ValidateNotNullOrEmpty()]
        [string]$TargetVersion
    )

    $firstPackage = $Findings[0].Package
    $ecosystem = $firstPackage.Host.Ecosystem
    $sourceName = $firstPackage.SourceName
    $prefix = "Action for source package '$sourceName' on '$ecosystem':"
    $isUpdate = $PSBoundParameters.ContainsKey('TargetVersion')

    foreach ($finding in $Findings) {
        $package = $finding.Package
        $id = if ($null -ne $finding.Cve) { $finding.Cve } else { $finding.OsvIds -join ', ' }
        $label = "$id in '$($package.Name)' on '$($package.Host.Address)'"

        if ($finding.Status -ne 'Vulnerable') {
            throw "$prefix every finding must be Vulnerable; '$($package.Name)' on '$($package.Host.Address)' is $($finding.Status)."
        }
        if ($null -eq $finding.Score) {
            throw "$prefix finding $label needs a score."
        }
        if ($null -eq $package.Host.Ecosystem) {
            throw "$prefix host '$($package.Host.Address)' has no ecosystem."
        }
        if ($package.Host.Ecosystem -cne $ecosystem -or $package.SourceName -cne $sourceName) {
            throw "$prefix every finding must have the same ecosystem and source package; finding $label is '$($package.SourceName)' on '$($package.Host.Ecosystem)'."
        }
        if ($isUpdate -and $null -eq $finding.FixedVersion) {
            throw "$prefix finding $label has no fixed version, so it belongs in a NoPatch action."
        }
        if (-not $isUpdate -and $null -ne $finding.FixedVersion) {
            throw "$prefix finding $label has fixed version '$($finding.FixedVersion)', so the action needs a target version."
        }
    }

    if ($isUpdate -and $TargetVersion -cnotin $Findings.FixedVersion) {
        throw "$prefix target version '$TargetVersion' is not a fixed version of any finding."
    }

    # Each host once. The set compares objects by identity: findings on the same host hold the
    # same HeadStart.Host object. The list keeps the order in which the hosts first appear.
    # Hosts stays a List, not an array: every array has its own Address() method, so
    # $action.Hosts.Address on an array would return that method instead of the addresses.
    $seenHosts = [System.Collections.Generic.HashSet[object]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    $hostList = [System.Collections.Generic.List[object]]::new()

    # A SortedSet keeps each text once and in order. Ordinal: the same order on every computer,
    # and OSV IDs that differ only in letter case stay apart.
    $ordinal = [System.StringComparer]::Ordinal
    $packageNames = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $cves = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $kevCves = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $otherIds = [System.Collections.Generic.SortedSet[string]]::new($ordinal)
    $kevChecked = $true

    # Add returns whether the value was new; $null = keeps that out of the function's output.
    foreach ($finding in $Findings) {
        if ($seenHosts.Add($finding.Package.Host)) {
            $hostList.Add($finding.Package.Host)
        }
        $null = $packageNames.Add($finding.Package.Name)

        if ($null -eq $finding.Cve) {
            $otherIds.UnionWith([string[]]$finding.OsvIds)
            continue
        }
        $null = $cves.Add($finding.Cve)
        if ($finding.OnKev -eq 'Yes') {
            $null = $kevCves.Add($finding.Cve)
        } elseif ($finding.OnKev -ne 'No') {
            $kevChecked = $false
        }
    }

    # An empty list means "checked, none exploited", so without a checked CVE there is no list.
    $kevResult = $null
    if ($kevChecked -and $cves.Count -gt 0) {
        $kevResult = [string[]]@($kevCves)
    }

    if ($isUpdate) {
        $type = 'Update'
        $target = $TargetVersion
    } else {
        $type = 'NoPatch'
        $target = $null
    }

    [PSCustomObject]@{
        PSTypeName    = 'HeadStart.Action'
        Score         = ($Findings.Score | Measure-Object -Maximum).Maximum
        Type          = $type
        Ecosystem     = $ecosystem
        SourceName    = $sourceName
        TargetVersion = $target
        PackageNames  = [string[]]@($packageNames)
        Hosts         = $hostList
        Cves          = [string[]]@($cves)
        KevCves       = $kevResult
        OtherIds      = [string[]]@($otherIds)
        Findings      = $Findings
    }
}
