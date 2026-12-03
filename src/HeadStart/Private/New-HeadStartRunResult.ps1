<#
.SYNOPSIS
    Creates a HeadStart.RunResult object.
.DESCRIPTION
    Builds the standard object that holds everything one run produced: when it ran, every host
    with its status, the collected packages, the findings, the action list and the state of
    each data source. Reports and exports are made from this object only.

    The factory checks that the objects belong together: every package's host is in Hosts,
    every finding's package is in Packages and every finding of an action is in Findings. So a
    RunResult is complete in itself. Objects are compared by identity, because the standard
    objects hold references to each other, not copies.

    HostsTotal and HostsScanned (hosts with status Ready) are counted here, so every report
    shows the same coverage. All collections are stored as Lists: a member such as Address is
    then read from every element (an array has its own Address() method).
.PARAMETER Start
    When the run started.
.PARAMETER End
    When the run ended. Not before Start.
.PARAMETER Hosts
    Every HeadStart.Host of the run, including the failed ones. At least one; every host must
    have been checked (no status NotChecked), and each host object appears once.
.PARAMETER Packages
    Every HeadStart.Package collected in the run. May be empty.
.PARAMETER Findings
    Every HeadStart.Finding of the run, NotAssessed included. May be empty.
.PARAMETER Actions
    The HeadStart.Action objects of the action list. May be empty.
.PARAMETER Sources
    One HeadStart.Source per data source used in the run, each name once. May be empty.
.EXAMPLE
    New-HeadStartRunResult -Start $start -End (Get-Date) -Hosts $hosts -Packages $packages -Findings $findings -Actions $actions -Sources $sources

    Creates the RunResult of a run from all the objects it produced.
#>
function New-HeadStartRunResult {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only; changes no system state.')]
    [CmdletBinding()]
    [OutputType('HeadStart.RunResult')]
    param (
        # A DateTimeOffset cannot be $null: binding $null already fails on the type conversion.
        [Parameter(Mandatory)]
        [DateTimeOffset]$Start,

        [Parameter(Mandatory)]
        [DateTimeOffset]$End,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [PSTypeName('HeadStart.Host')]
        [PSCustomObject[]]$Hosts,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('HeadStart.Package')]
        [PSCustomObject[]]$Packages,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject[]]$Findings,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('HeadStart.Action')]
        [PSCustomObject[]]$Actions,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('HeadStart.Source')]
        [PSCustomObject[]]$Sources
    )

    if ($End -lt $Start) {
        throw "Run result: End ($End) is before Start ($Start)."
    }

    # Sets that compare objects by identity, to check which objects belong to this run.
    $comparer = [System.Collections.Generic.ReferenceEqualityComparer]::Instance
    $hostSet = [System.Collections.Generic.HashSet[object]]::new($comparer)

    # One pass per host: a run has far fewer hosts than packages.
    foreach ($runHost in $Hosts) {
        if ($runHost.Status -eq 'NotChecked') {
            throw "Run result: host '$($runHost.Address)' still has status NotChecked; every host must be checked before the run ends."
        }
        if (-not $hostSet.Add($runHost)) {
            throw "Run result: host '$($runHost.Address)' appears twice in Hosts."
        }
    }

    # Packages, findings and actions are checked with one .NET call each (IsSubsetOf): with
    # 700,000 packages a PowerShell loop takes about 15 seconds, the set check under a second.
    # Only when a check fails, a loop looks for the object to name in the error message.
    # .ForEach('Host') collects that field of every element, and nothing for an empty list.
    $packageHosts = [System.Collections.Generic.HashSet[object]]::new([object[]]$Packages.ForEach('Host'), $comparer)
    if (-not $packageHosts.IsSubsetOf($hostSet)) {
        $package = $Packages | Where-Object { -not $hostSet.Contains($_.Host) } | Select-Object -First 1
        throw "Run result: package '$($package.Name)' on '$($package.Host.Address)' belongs to a host that is not in Hosts."
    }

    $packageSet = [System.Collections.Generic.HashSet[object]]::new([object[]]$Packages, $comparer)
    $findingPackages = [System.Collections.Generic.HashSet[object]]::new([object[]]$Findings.ForEach('Package'), $comparer)
    if (-not $findingPackages.IsSubsetOf($packageSet)) {
        $finding = $Findings | Where-Object { -not $packageSet.Contains($_.Package) } | Select-Object -First 1
        $what = if ($finding.Cve) { $finding.Cve } else { $finding.Status }
        throw "Run result: finding $what for package '$($finding.Package.Name)' on '$($finding.Package.Host.Address)' belongs to a package that is not in Packages."
    }

    # Each action holds a list of findings. The script-block form of ForEach puts every finding
    # of every action in one flat list; ForEach('Findings') would keep the lists themselves.
    $findingSet = [System.Collections.Generic.HashSet[object]]::new([object[]]$Findings, $comparer)
    $actionFindings = [System.Collections.Generic.HashSet[object]]::new([object[]]$Actions.ForEach({ $_.Findings }), $comparer)
    if (-not $actionFindings.IsSubsetOf($findingSet)) {
        $action = $Actions | Where-Object { -not $findingSet.IsSupersetOf([object[]]$_.Findings) } | Select-Object -First 1
        throw "Run result: the action for '$($action.SourceName)' on '$($action.Ecosystem)' holds a finding that is not in Findings."
    }

    # Source names compared without case: 'nvd' and 'NVD' are the same source.
    $sourceNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($source in $Sources) {
        if (-not $sourceNames.Add($source.Name)) {
            throw "Run result: source '$($source.Name)' appears twice in Sources."
        }
    }

    [PSCustomObject]@{
        PSTypeName   = 'HeadStart.RunResult'
        Start        = $Start
        End          = $End
        HostsTotal   = $Hosts.Count
        HostsScanned = @($Hosts | Where-Object { $_.Status -eq 'Ready' }).Count
        Hosts        = [System.Collections.Generic.List[object]]$Hosts
        Packages     = [System.Collections.Generic.List[object]]$Packages
        Findings     = [System.Collections.Generic.List[object]]$Findings
        Actions      = [System.Collections.Generic.List[object]]$Actions
        Sources      = [System.Collections.Generic.List[object]]$Sources
    }
}
