<#
.SYNOPSIS
    Collects the installed packages of a Debian or Ubuntu host as HeadStart.Package objects.
.DESCRIPTION
    The collector for hosts that use dpkg. It makes two ssh calls with Invoke-HeadStartSsh:

    1. DpkgPackages: the package list, read by ConvertFrom-HeadStartDpkgOutput. This list is
       required. When ssh fails, when a line is not valid or when no package is listed, the
       function writes error HeadStartCollectFailed with the reason and returns no package: an
       incomplete list must never look like a complete scan.
    2. RunningServices: the running services, read by ConvertFrom-HeadStartServiceOutput. This
       list only sets Running. When it cannot be read, or the host does not run systemd, every
       package gets Running Unknown and one warning says why.

    Every package gets Running Yes when it owns the program of a running service, No when
    systemd answered and no running service uses it, and Unknown when the services are not
    known. Each package refers to the host object itself, not a copy.

    Only a missing ssh program stops the run, because then no host can be reached.
.PARAMETER TargetHost
    The HeadStart.Host to collect from. Its status must be Ready, so it passed the host check.
.PARAMETER ConnectTimeoutSeconds
    Seconds ssh waits for the connection, 1 to 60: the ConnectTimeoutSeconds setting.
.PARAMETER CommandTimeoutSeconds
    Seconds each ssh call may take, the connection included, 5 to 600: the
    CommandTimeoutSeconds setting.
.PARAMETER SshConfigPath
    Full path of an ssh configuration file for both ssh calls: the SshConfigPath setting. Empty
    (default) uses the ssh configuration of the user.
.EXAMPLE
    Get-HeadStartDebianPackage -TargetHost $readyHost -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60

    Returns one HeadStart.Package per installed package of the host in $readyHost.
#>
function Get-HeadStartDebianPackage {
    [CmdletBinding()]
    [OutputType('HeadStart.Package')]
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

    $address = $TargetHost.Address
    $sshFields = @{
        Address               = $address
        Port                  = $TargetHost.Port
        User                  = $TargetHost.User
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds
        CommandTimeoutSeconds = $CommandTimeoutSeconds
        SshConfigPath         = $SshConfigPath
    }

    # Step 1: the package list. Any problem means the host cannot be assessed.
    Write-Verbose -Message "Reading the package list of '$address' over ssh."
    $failure = $null
    try {
        [string[]]$dpkgLines = @(Invoke-HeadStartSsh @sshFields -Command 'DpkgPackages' -ErrorAction Stop)
        $packageFields = @(ConvertFrom-HeadStartDpkgOutput -Content $dpkgLines -ErrorAction Stop)
    } catch {
        # FullyQualifiedErrorId is '<ErrorId>,<function name>'; only the ErrorId is needed.
        $errorId = ($_.FullyQualifiedErrorId -split ',')[0]
        if ($errorId -notlike 'HeadStartSsh*' -and $errorId -ne 'HeadStartDpkgLineInvalid') {
            # Not a per-host failure (the ssh program is missing): stop the run.
            throw
        }
        $failure = $_.Exception.Message
    }
    if ($null -eq $failure -and $packageFields.Count -eq 0) {
        $failure = 'dpkg-query listed no installed packages.'
    }
    if ($null -ne $failure) {
        $collectError = @{
            Message      = "The package list of '$address' could not be read: $failure"
            ErrorId      = 'HeadStartCollectFailed'
            Category     = 'ReadError'
            TargetObject = $TargetHost
        }
        Write-Error @collectError
        return
    }

    # Step 2: the running services. A problem here only makes Running unknown.
    Write-Verbose -Message "Reading the running services of '$address' over ssh."
    $runningPackages = $null
    try {
        [string[]]$serviceLines = @(Invoke-HeadStartSsh @sshFields -Command 'RunningServices' -ErrorAction Stop)
        $services = ConvertFrom-HeadStartServiceOutput -Content $serviceLines -ErrorAction Stop
        if ($services.SystemdFound) {
            $runningPackages = [System.Collections.Generic.HashSet[string]]::new([string[]]$services.RunningPackages, [System.StringComparer]::Ordinal)
        } else {
            Write-Warning -Message "Running services on '$address' (port $($TargetHost.Port)) are unknown, because the host does not run systemd. Every package gets Running Unknown."
        }
    } catch {
        $errorId = ($_.FullyQualifiedErrorId -split ',')[0]
        if ($errorId -notlike 'HeadStartSsh*' -and $errorId -notlike 'HeadStartService*') {
            throw
        }
        Write-Warning -Message "Running services on '$address' (port $($TargetHost.Port)) are unknown, so every package gets Running Unknown: $($_.Exception.Message)"
    }

    foreach ($fields in $packageFields) {
        # $null on the left: an empty set is still a known answer ("nothing runs from a package").
        if ($null -eq $runningPackages) {
            $running = 'Unknown'
        } elseif ($runningPackages.Contains($fields.Name)) {
            $running = 'Yes'
        } else {
            $running = 'No'
        }
        New-HeadStartPackage -TargetHost $TargetHost @fields -Running $running
    }
}
