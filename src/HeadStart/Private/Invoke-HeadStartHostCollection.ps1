<#
.SYNOPSIS
    Collects the packages of one Ready host with the collector for its operating system.
.DESCRIPTION
    Picks the collector from a table keyed by the Os of the host (debian and ubuntu use
    Get-HeadStartDebianPackage) and runs it. A new operating system only needs a new collector
    that returns HeadStart.Package objects and one line in that table.

    The result is one hashtable:
    - Host: the host object itself when the collector succeeded. When the collector wrote error
      HeadStartCollectFailed, or there is no collector for the operating system, a new host with
      status CollectFailed and the reason, made by New-HeadStartHost; the input is not changed.
    - Packages: a list with the packages; empty when the collection failed.

    A failing host never stops the run and writes no error: its status and reason are in the
    returned host. Warnings of the collector are passed on. Only an error that is not about this
    one host, such as a missing ssh program, stops the run.
.PARAMETER TargetHost
    The HeadStart.Host to collect from. Its status must be Ready, so it passed the host check.
.PARAMETER ConnectTimeoutSeconds
    Seconds ssh waits for the connection, 1 to 60: the ConnectTimeoutSeconds setting.
.PARAMETER CommandTimeoutSeconds
    Seconds each ssh call may take, the connection included, 5 to 600: the
    CommandTimeoutSeconds setting.
.PARAMETER SshConfigPath
    Full path of an ssh configuration file, passed to the collector: the SshConfigPath setting.
    Empty (default) uses the ssh configuration of the user.
.EXAMPLE
    Invoke-HeadStartHostCollection -TargetHost $readyHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60

    Returns @{ Host = $readyHost; Packages = <its packages> }, or a CollectFailed host with an
    empty package list.
#>
function Invoke-HeadStartHostCollection {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Host')]
        [ValidateScript({ $_.Status -eq 'Ready' }, ErrorMessage = 'The host is not Ready: only a host that passed the host check can be collected.')]
        $TargetHost,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds,

        [Parameter(Mandatory)]
        [ValidateRange(5, 600)]
        [int]$CommandTimeoutSeconds,

        [ValidateScript({ $_ -eq '' -or [System.IO.Path]::IsPathFullyQualified($_) }, ErrorMessage = "'{0}' is not a full path.")]
        [string]$SshConfigPath = ''
    )

    # The collector for each operating system (the ID from os-release).
    $collectors = @{
        debian = 'Get-HeadStartDebianPackage'
        ubuntu = 'Get-HeadStartDebianPackage'
    }

    $address = $TargetHost.Address
    $os = $TargetHost.Os
    $packages = [System.Collections.Generic.List[PSObject]]::new()
    $failure = $null

    if ([string]::IsNullOrEmpty($os) -or -not $collectors.ContainsKey($os)) {
        $osName = if ([string]::IsNullOrEmpty($os)) { 'unknown' } else { $os }
        $failure = "HeadStart has no package collector for the operating system '$osName' of '$address'."
    } else {
        $collector = $collectors[$os]
        Write-Verbose -Message "Collecting the packages of '$address' with $collector."
        try {
            $collectParameters = @{
                TargetHost            = $TargetHost
                ConnectTimeoutSeconds = $ConnectTimeoutSeconds
                CommandTimeoutSeconds = $CommandTimeoutSeconds
                SshConfigPath         = $SshConfigPath
            }
            foreach ($package in @(& $collector @collectParameters -ErrorAction Stop)) {
                $packages.Add($package)
            }
        } catch {
            # FullyQualifiedErrorId is '<ErrorId>,<function name>'; only the ErrorId is needed.
            if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'HeadStartCollectFailed') {
                # Not a failure of this host (the ssh program is missing): stop the run.
                throw
            }
            $failure = $_.Exception.Message
        }
    }

    if ($null -ne $failure) {
        $hostFields = @{
            Address = $address
            Port    = $TargetHost.Port
            User    = $TargetHost.User
            Status  = 'CollectFailed'
            Reason  = $failure
        }
        # The operating system stays known: only the fields that have a value are passed on.
        foreach ($name in @('Os', 'OsVersion', 'Ecosystem')) {
            if (-not [string]::IsNullOrEmpty($TargetHost.$name)) {
                $hostFields[$name] = $TargetHost.$name
            }
        }
        Write-Verbose -Message "Collecting '$address' failed: $failure"
        return @{
            Host     = New-HeadStartHost @hostFields
            Packages = [System.Collections.Generic.List[PSObject]]::new()
        }
    }

    Write-Verbose -Message "Collected $($packages.Count) package(s) of '$address'."
    @{
        Host     = $TargetHost
        Packages = $packages
    }
}
