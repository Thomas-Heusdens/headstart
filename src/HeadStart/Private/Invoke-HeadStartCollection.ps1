<#
.SYNOPSIS
    Collects the packages of every Ready host, several hosts at the same time, with a progress bar.
.DESCRIPTION
    Runs Invoke-HeadStartHostCollection for every host with status Ready. Hosts with another
    status are not collected and are returned as they are.

    With MaxParallelHosts 1 the hosts are collected one after the other in the current runspace.
    With a higher number, ForEach-Object -Parallel collects up to that many hosts at the same
    time, each in its own runspace, which loads the HeadStart module itself. The objects are
    passed between the runspaces as they are, not as copies, so a package still refers to the
    host object that is returned.

    The progress bar shows how many Ready hosts are collected. Warnings of a collection are
    passed on. A failing host never stops the run: Invoke-HeadStartHostCollection returns it with
    status CollectFailed. Only an error that is not about one host, such as a missing ssh
    program, stops the run.

    The result is one hashtable:
    - Hosts: every host, in the order of the input; a host whose collection failed is replaced by
      its CollectFailed host.
    - Packages: the packages of every collected host, in the order of the hosts.
.PARAMETER InputObject
    The HeadStart.Host objects of the run, for example from Test-HeadStartHost. At least one.
.PARAMETER MaxParallelHosts
    Number of hosts collected at the same time, 1 to 64: the MaxParallelHosts setting.
.PARAMETER ConnectTimeoutSeconds
    Seconds ssh waits for the connection, 1 to 60: the ConnectTimeoutSeconds setting.
.PARAMETER CommandTimeoutSeconds
    Seconds each ssh call may take, the connection included, 5 to 600: the
    CommandTimeoutSeconds setting.
.PARAMETER SshConfigPath
    Full path of an ssh configuration file for every host: the SshConfigPath setting. Empty
    (default) uses the ssh configuration of the user.
.EXAMPLE
    Invoke-HeadStartCollection -InputObject $checkedHosts -MaxParallelHosts 10 -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60

    Collects up to 10 hosts at the same time and returns @{ Hosts = ...; Packages = ... }.
#>
function Invoke-HeadStartCollection {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [PSTypeName('HeadStart.Host')]
        [object[]]$InputObject,

        [Parameter(Mandatory)]
        [ValidateRange(1, 64)]
        [int]$MaxParallelHosts,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds,

        [Parameter(Mandatory)]
        [ValidateRange(5, 600)]
        [int]$CommandTimeoutSeconds,

        [ValidateScript({ $_ -eq '' -or [System.IO.Path]::IsPathFullyQualified($_) }, ErrorMessage = "'{0}' is not a full path.")]
        [string]$SshConfigPath = ''
    )

    $progressActivity = 'Collecting packages'

    # The Ready hosts with their place in the input, to put every result back in its place.
    $work = [System.Collections.Generic.List[PSObject]]::new()
    for ($index = 0; $index -lt $InputObject.Count; $index++) {
        if ($InputObject[$index].Status -eq 'Ready') {
            $work.Add([PSCustomObject]@{ Index = $index; Host = $InputObject[$index] })
        }
    }

    # The result of each collected host, by its place in the input.
    $resultByIndex = @{}
    $addResult = {
        param($Index, $Result)
        $resultByIndex[$Index] = $Result
        $done = $resultByIndex.Count
        $progress = @{
            Activity         = $progressActivity
            Status           = "$done of $($work.Count) host(s) collected"
            PercentComplete  = [int](100 * $done / $work.Count)
            CurrentOperation = "Last: $($Result.Host.Address)"
        }
        Write-Progress @progress
    }

    if ($work.Count -gt 0) {
        Write-Progress -Activity $progressActivity -Status "0 of $($work.Count) host(s) collected" -PercentComplete 0
        $sshSettings = @{
            ConnectTimeoutSeconds = $ConnectTimeoutSeconds
            CommandTimeoutSeconds = $CommandTimeoutSeconds
            SshConfigPath         = $SshConfigPath
        }

        if ($MaxParallelHosts -eq 1) {
            foreach ($item in $work) {
                $result = Invoke-HeadStartHostCollection -TargetHost $item.Host @sshSettings
                & $addResult $item.Index $result
            }
        } else {
            # A new runspace has no HeadStart functions: it loads the module from its own folder.
            $manifestPath = Join-Path -Path $MyInvocation.MyCommand.Module.ModuleBase -ChildPath 'HeadStart.psd1'
            # One object shared by every runspace ($using: passes the object itself, not a copy).
            # The runspaces load the module one at a time: loading the same files in several
            # runspaces at the same moment once failed with "An item with the same key has
            # already been added".
            $loadLock = [object]::new()
            $work | ForEach-Object -ThrottleLimit $MaxParallelHosts -Parallel {
                $item = $_
                try {
                    $module = Get-Module -Name 'HeadStart'
                    if ($null -eq $module) {
                        $lock = $using:loadLock
                        [System.Threading.Monitor]::Enter($lock)
                        try {
                            $module = Import-Module -Name $using:manifestPath -PassThru -ErrorAction Stop
                        } finally {
                            [System.Threading.Monitor]::Exit($lock)
                        }
                    }
                    $result = & $module {
                        param($TargetHost, $SshSettings)
                        Invoke-HeadStartHostCollection -TargetHost $TargetHost @SshSettings
                    } $item.Host $using:sshSettings
                    [PSCustomObject]@{ Index = $item.Index; Result = $result; Failure = $null }
                } catch {
                    # -Parallel does not support -ErrorAction, so the error comes back as data.
                    [PSCustomObject]@{ Index = $item.Index; Result = $null; Failure = $_ }
                }
            } | ForEach-Object {
                if ($null -ne $_.Failure) {
                    # Not a failure of one host (the ssh program is missing): stop the whole run,
                    # which also stops the runspaces that are still running.
                    throw $_.Failure
                }
                & $addResult $_.Index $_.Result
            }
        }

        Write-Progress -Activity $progressActivity -Completed
    }

    $hosts = [System.Collections.Generic.List[PSObject]]::new()
    $packages = [System.Collections.Generic.List[PSObject]]::new()
    for ($index = 0; $index -lt $InputObject.Count; $index++) {
        if ($resultByIndex.ContainsKey($index)) {
            $hosts.Add($resultByIndex[$index].Host)
            $packages.AddRange($resultByIndex[$index].Packages)
        } else {
            $hosts.Add($InputObject[$index])
        }
    }

    @{
        Hosts    = $hosts
        Packages = $packages
    }
}
