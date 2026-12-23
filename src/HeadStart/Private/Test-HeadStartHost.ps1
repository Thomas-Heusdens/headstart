<#
.SYNOPSIS
    Checks whether a host can be scanned and returns it with a status and a reason.
.DESCRIPTION
    Runs the host check in four steps and stops at the first one that fails:

    1. The host name is looked up (Resolve-HeadStartHostName). Failure: NameNotResolved.
    2. The SSH port is tested with a TCP connection (Test-Connection). Failure: PortUnreachable.
    3. ssh logs in with a key and reads /etc/os-release (Invoke-HeadStartSsh). Failure:
       NameNotResolved, PortUnreachable or LoginFailed, depending on what ssh reports, also
       LoginFailed when ssh does not finish within CommandTimeoutSeconds; NotSupported when the
       host has no readable os-release file.
    4. The os-release file is turned into an OSV ecosystem name (ConvertFrom-HeadStartOsRelease
       and Get-HeadStartEcosystem). Failure: NotSupported.

    When every step succeeds, the host gets status Ready with Os, OsVersion and Ecosystem.

    A failing host never stops the run: it is returned with its status and the reason of the
    failing step, and no error is written. Only a missing ssh program stops the run, because then
    no host can be checked. The input object is never changed; every result is a new
    HeadStart.Host made by New-HeadStartHost.
.PARAMETER InputObject
    The HeadStart.Host to check, for example from Import-HeadStartHostList. Accepts pipeline input.
.PARAMETER TimeoutSeconds
    Seconds each step may take: the name lookup, the port check and the SSH connection. 1 to 60;
    the run passes ConnectTimeoutSeconds from the configuration.
.PARAMETER CommandTimeoutSeconds
    Seconds the ssh step may take in total, the connection included. 5 to 600; the run passes
    CommandTimeoutSeconds from the configuration.
.PARAMETER SshConfigPath
    Full path of an ssh configuration file for the ssh step; empty (default) uses the ssh
    configuration of the user. The run passes SshConfigPath from the configuration.
.EXAMPLE
    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' | Test-HeadStartHost -TimeoutSeconds 5 -CommandTimeoutSeconds 60

    Returns host01.example.test with status Ready and its ecosystem, for example Debian:12, or with
    a failure status and the reason.
#>
function Test-HeadStartHost {
    [CmdletBinding()]
    [OutputType('HeadStart.Host')]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Host')]
        $InputObject,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$TimeoutSeconds,

        [Parameter(Mandatory)]
        [ValidateRange(5, 600)]
        [int]$CommandTimeoutSeconds,

        [ValidateScript({ $_ -eq '' -or [System.IO.Path]::IsPathFullyQualified($_) }, ErrorMessage = "'{0}' is not a full path.")]
        [string]$SshConfigPath = ''
    )

    begin {
        # The status a host gets for each error that Invoke-HeadStartSsh can write.
        $statusBySshError = @{
            HeadStartSshNameNotResolved = 'NameNotResolved'
            HeadStartSshConnectFailed   = 'PortUnreachable'
            HeadStartSshHostKeyRejected = 'LoginFailed'
            HeadStartSshLoginFailed     = 'LoginFailed'
            HeadStartSshFailed          = 'LoginFailed'
            HeadStartSshTimedOut        = 'LoginFailed'
            HeadStartSshCommandFailed   = 'NotSupported'
        }
    }

    process {
        $address = $InputObject.Address
        $port = $InputObject.Port
        $hostFields = @{
            Address = $address
            Port    = $port
            User    = $InputObject.User
        }

        # Step 1: the host name.
        Write-Verbose -Message "Looking up '$address'."
        try {
            $null = Resolve-HeadStartHostName -Name $address -TimeoutSeconds $TimeoutSeconds -ErrorAction Stop
        } catch {
            New-HeadStartHost @hostFields -Status 'NameNotResolved' -Reason $_.Exception.Message
            return
        }

        # Step 2: the SSH port.
        Write-Verbose -Message "Testing port $port on '$address'."
        try {
            # -Count 1: one connection attempt (the default is 4). -Quiet: $true or $false only.
            $portOpen = Test-Connection -TargetName $address -TcpPort $port -Count 1 -TimeoutSeconds $TimeoutSeconds -Quiet -ErrorAction Stop
        } catch {
            New-HeadStartHost @hostFields -Status 'PortUnreachable' -Reason "Port $port on '$address' could not be checked: $($_.Exception.Message)"
            return
        }
        if (-not $portOpen) {
            $reason = "Port $port on '$address' did not answer within $TimeoutSeconds second(s). Check that the host is running, that SSH listens on port $port and that no firewall blocks it."
            New-HeadStartHost @hostFields -Status 'PortUnreachable' -Reason $reason
            return
        }

        # Step 3: log in and read os-release.
        Write-Verbose -Message "Reading os-release on '$address' over ssh."
        try {
            $sshSettings = @{
                ConnectTimeoutSeconds = $TimeoutSeconds
                CommandTimeoutSeconds = $CommandTimeoutSeconds
                SshConfigPath         = $SshConfigPath
            }
            [string[]]$osReleaseLines = @(Invoke-HeadStartSsh @hostFields -Command 'OsRelease' @sshSettings -ErrorAction Stop)
        } catch {
            # FullyQualifiedErrorId is '<ErrorId>,<function name>'; only the ErrorId is needed.
            $errorId = ($_.FullyQualifiedErrorId -split ',')[0]
            if (-not $statusBySshError.ContainsKey($errorId)) {
                # Not a per-host failure (the ssh program is missing): stop the run.
                throw
            }
            New-HeadStartHost @hostFields -Status $statusBySshError[$errorId] -Reason $_.Exception.Message
            return
        }

        # Step 4: the operating system.
        $osRelease = ConvertFrom-HeadStartOsRelease -Content $osReleaseLines
        try {
            $ecosystem = Get-HeadStartEcosystem -OsRelease $osRelease -ErrorAction Stop
        } catch {
            New-HeadStartHost @hostFields -Status 'NotSupported' -Reason $_.Exception.Message
            return
        }

        Write-Verbose -Message "'$address' is ready: $ecosystem."
        New-HeadStartHost @hostFields -Status 'Ready' -Os $osRelease['ID'] -OsVersion $osRelease['VERSION_ID'] -Ecosystem $ecosystem
    }
}
