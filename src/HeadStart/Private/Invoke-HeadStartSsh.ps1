<#
.SYNOPSIS
    Runs one fixed command on a host over ssh and returns its output lines.
.DESCRIPTION
    The only place where HeadStart runs ssh, through Invoke-HeadStartProcess: without a shell,
    with an empty standard input and with a time limit for the whole command. The options are
    fixed: BatchMode=yes (never ask for a password or a new host key), ConnectTimeout from
    ConnectTimeoutSeconds, the port and user as separate options, and -- before the address so it
    can never be read as an option. The remote command is chosen by name from a fixed list; no
    text from outside is ever added to it. The host key must already be in known_hosts.

    On success the standard output lines are returned. On a failure nothing is returned and an
    error is written with the reason, what to check and the last ssh message:

    - HeadStartSshNameNotResolved: the host name does not resolve.
    - HeadStartSshConnectFailed: no connection (refused, timed out, unreachable).
    - HeadStartSshHostKeyRejected: the host key is unknown or has changed.
    - HeadStartSshLoginFailed: the key login was refused.
    - HeadStartSshFailed: another ssh error.
    - HeadStartSshCommandFailed: the login worked, the command ended with an error.
    - HeadStartSshTimedOut: ssh did not finish within CommandTimeoutSeconds and was stopped.

    The error does not stop the caller by itself: the caller chooses with -ErrorAction. Only a
    missing ssh program, or one that cannot be started, stops the run, because then no host can
    be reached.
.PARAMETER Address
    Host name, IPv4 address or IPv6 address, as accepted by Test-HeadStartAddress.
.PARAMETER Port
    SSH port of the host, 1 to 65535.
.PARAMETER User
    User name for the SSH login, with the same rules as for a HeadStart.Host.
.PARAMETER Command
    Name of the remote command:
    - OsRelease reads /etc/os-release, or /usr/lib/os-release when it is missing.
    - DpkgPackages lists the packages with dpkg-query: status, name, version, source package and
      source version, separated by tabs.
    - RunningServices lists the running systemd services with their program and the packages
      that own it, separated by tabs, or HEADSTART-NO-SYSTEMD on a host without systemd.
.PARAMETER ConnectTimeoutSeconds
    Seconds ssh waits for the connection, 1 to 60: the ConnectTimeoutSeconds setting.
.PARAMETER CommandTimeoutSeconds
    Seconds the whole ssh call may take, the connection included, 5 to 600: the
    CommandTimeoutSeconds setting.
.PARAMETER SshConfigPath
    Full path of an ssh configuration file that ssh uses instead of the one of the user: the
    SshConfigPath setting. Empty (default) uses the configuration of the user. The fixed options
    above win over the file.
.EXAMPLE
    Invoke-HeadStartSsh -Address 'host01.example.test' -Port 22 -User 'scanuser' -Command 'OsRelease' -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60

    Returns the lines of the os-release file of host01.example.test.
#>
function Invoke-HeadStartSsh {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ Test-HeadStartAddress -Address $_ }, ErrorMessage = "'{0}' is not a valid IPv4 address, IPv6 address or host name.")]
        [string]$Address,

        [Parameter(Mandatory)]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -cmatch '\A[a-z_][a-z0-9_-]{0,31}\z' }, ErrorMessage = "'{0}' is not a valid user name: use 1 to 32 lowercase letters, digits, underscores or hyphens, starting with a letter or an underscore.")]
        [string]$User,

        [Parameter(Mandatory)]
        [ValidateSet('OsRelease', 'DpkgPackages', 'RunningServices')]
        [string]$Command,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$ConnectTimeoutSeconds,

        [Parameter(Mandatory)]
        [ValidateRange(5, 600)]
        [int]$CommandTimeoutSeconds,

        [ValidateScript({ $_ -eq '' -or [System.IO.Path]::IsPathFullyQualified($_) }, ErrorMessage = "'{0}' is not a full path.")]
        [string]$SshConfigPath = ''
    )

    # The only commands HeadStart runs on a host. They only read. RunningServices: on a host
    # with systemd, one line per running service with its program (from ExecStart) and the
    # packages that own that program, also under the other path when /usr is merged; without
    # systemd only a fixed marker; when systemctl fails, exit code 1.
    $runningServices = @'
if [ ! -d /run/systemd/system ]; then
    echo 'HEADSTART-NO-SYSTEMD'
    exit 0
fi
units=$(systemctl list-units --type=service --state=running --no-legend --plain) || exit 1
printf '%s\n' "$units" | while read -r unit rest; do
    [ -n "$unit" ] || continue
    program=$(systemctl show --property=ExecStart --value -- "$unit" | sed -n 's/^{ path=\([^ ;]*\) .*/\1/p' | head -n 1)
    owner=''
    if [ -n "$program" ]; then
        owner=$(dpkg-query -S -- "$program" 2>/dev/null | grep -v '^diversion ' | head -n 1 | sed 's/: \/.*$//')
        if [ -z "$owner" ]; then
            case $program in
                /usr/*) other=${program#/usr} ;;
                *) other=/usr$program ;;
            esac
            owner=$(dpkg-query -S -- "$other" 2>/dev/null | grep -v '^diversion ' | head -n 1 | sed 's/: \/.*$//')
        fi
    fi
    printf '%s\t%s\t%s\n' "$unit" "$program" "$owner"
done
'@
    $remoteCommands = @{
        OsRelease       = 'cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release'
        DpkgPackages    = 'dpkg-query -W -f ''${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n'''
        # Without carriage returns, also when the file was checked out with CRLF line endings.
        RunningServices = $runningServices -replace "`r", ''
    }

    $arguments = @(
        if ($SshConfigPath -ne '') {
            '-F', $SshConfigPath
        }
        '-o', 'BatchMode=yes'
        '-o', "ConnectTimeout=$ConnectTimeoutSeconds"
        '-p', "$Port"
        '-l', $User
        '--', $Address
        $remoteCommands[$Command]
    )

    try {
        $result = Invoke-HeadStartProcess -FilePath 'ssh' -ArgumentList $arguments -TimeoutSeconds $CommandTimeoutSeconds
    } catch [System.Management.Automation.CommandNotFoundException] {
        throw 'The ssh program was not found. Install the OpenSSH client and make sure ssh is on the PATH, then start the run again.'
    }

    if ($result.TimedOut) {
        $timeoutError = @{
            Message      = "ssh to '$Address' on port $Port did not finish the command $Command within $CommandTimeoutSeconds second(s), so it was stopped. Check that the host is not overloaded and that the network is stable, or raise CommandTimeoutSeconds."
            ErrorId      = 'HeadStartSshTimedOut'
            Category     = 'OperationTimeout'
            TargetObject = $Address
        }
        Write-Error @timeoutError
        return
    }

    if ($result.ExitCode -eq 0) {
        foreach ($line in $result.Error) {
            # A warning on success, such as about the key exchange: only traced.
            Write-Verbose "ssh to '$Address': $line"
        }
        foreach ($line in $result.Output) {
            $line
        }
        return
    }

    # The last line of standard error that is not empty, as one short, safe line: the text can
    # come from the host, so control characters (such as terminal colour codes) are removed.
    $maxDetailLength = 200
    $lastError = @($result.Error.Where({ -not [string]::IsNullOrWhiteSpace($_) }))
    if ($lastError.Count -eq 0) {
        $detail = 'ssh gave no reason'
    } else {
        $detail = ($lastError[-1] -replace '\p{Cc}', ' ').Trim() -replace '\Assh: ', ''
        if ($detail.Length -gt $maxDetailLength) {
            $detail = $detail.Substring(0, $maxDetailLength) + '...'
        }
    }
    $allErrors = $result.Error -join "`n"

    # ssh uses exit code 255 for its own errors; any other code comes from the remote command.
    if ($result.ExitCode -ne 255) {
        $errorId = 'HeadStartSshCommandFailed'
        $category = 'InvalidResult'
        $reason = "The command $Command on '$Address' ended with exit code $($result.ExitCode)."
    } elseif ($allErrors -match 'Could not resolve hostname') {
        $errorId = 'HeadStartSshNameNotResolved'
        $category = 'ConnectionError'
        $reason = "ssh could not resolve the host name '$Address'. Check the spelling in the host list and the DNS settings of this computer."
    } elseif ($allErrors -match 'REMOTE HOST IDENTIFICATION HAS CHANGED') {
        $errorId = 'HeadStartSshHostKeyRejected'
        $category = 'SecurityError'
        $reason = "The SSH host key of '$Address' on port $Port has changed since it was trusted, so HeadStart did not log in. Someone may be intercepting the connection (man-in-the-middle), or the host was reinstalled. Check with the administrator of the host before you replace the key in known_hosts."
    } elseif ($allErrors -match 'Host key verification failed') {
        $errorId = 'HeadStartSshHostKeyRejected'
        $category = 'SecurityError'
        $reason = "The SSH host key of '$Address' on port $Port is not known on this computer, and HeadStart never trusts a new key by itself. Compare the key fingerprint with the administrator of the host, then add it to known_hosts, for example by logging in once with ssh."
    } elseif ($allErrors -match 'Permission denied') {
        $errorId = 'HeadStartSshLoginFailed'
        $category = 'AuthenticationError'
        $reason = "ssh could not log in to '$Address' as '$User' with a key. Check that the user exists on the host and that the public key of this computer is in its ~/.ssh/authorized_keys."
    } elseif ($allErrors -match 'Connection refused|Connection timed out|Operation timed out|No route to host|Network is unreachable|Connection reset') {
        $errorId = 'HeadStartSshConnectFailed'
        $category = 'ConnectionError'
        $reason = "ssh could not connect to '$Address' on port $Port. Check that the host is running, that SSH listens on that port and that no firewall blocks it."
    } else {
        $errorId = 'HeadStartSshFailed'
        $category = 'NotSpecified'
        $reason = "ssh to '$Address' on port $Port failed."
    }

    $sshError = @{
        Message      = "$reason ssh: $detail"
        ErrorId      = $errorId
        Category     = $category
        TargetObject = $Address
    }
    Write-Error @sshError
}
