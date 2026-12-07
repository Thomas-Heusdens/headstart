<#
.SYNOPSIS
    Runs one fixed command on a host over ssh and returns its output lines.
.DESCRIPTION
    The only place where HeadStart starts ssh. The options are fixed: BatchMode=yes (never ask
    for a password or a new host key), ConnectTimeout from TimeoutSeconds, the port and user as
    separate options, and -- before the address so it can never be read as an option. The
    remote command is chosen by name from a fixed list; no text from outside is ever added to
    it. The host key must already be in known_hosts.

    On success the standard output lines are returned. On a failure nothing is returned and an
    error is written with the reason, what to check and the last ssh message:

    - HeadStartSshNameNotResolved: the host name does not resolve.
    - HeadStartSshConnectFailed: no connection (refused, timed out, unreachable).
    - HeadStartSshHostKeyRejected: the host key is unknown or has changed.
    - HeadStartSshLoginFailed: the key login was refused.
    - HeadStartSshFailed: another ssh error.
    - HeadStartSshCommandFailed: the login worked, the command ended with an error.

    The error does not stop the caller by itself: the caller chooses with -ErrorAction. Only a
    missing ssh program stops the run, because then no host can be reached.
.PARAMETER Address
    Host name, IPv4 address or IPv6 address, as accepted by Test-HeadStartAddress.
.PARAMETER Port
    SSH port of the host, 1 to 65535.
.PARAMETER User
    User name for the SSH login, with the same rules as for a HeadStart.Host.
.PARAMETER Command
    Name of the remote command: OsRelease reads /etc/os-release, or /usr/lib/os-release when it
    is missing.
.PARAMETER TimeoutSeconds
    Seconds ssh waits for the connection, 1 to 60: the ConnectTimeoutSeconds setting.
.EXAMPLE
    Invoke-HeadStartSsh -Address 'host01.example.test' -Port 22 -User 'scanuser' -Command 'OsRelease' -TimeoutSeconds 5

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
        [ValidateSet('OsRelease')]
        [string]$Command,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$TimeoutSeconds
    )

    # The only commands HeadStart runs on a host. They only read.
    $remoteCommands = @{
        OsRelease = 'cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release'
    }

    $arguments = @(
        '-o', 'BatchMode=yes'
        '-o', "ConnectTimeout=$TimeoutSeconds"
        '-p', "$Port"
        '-l', $User
        '--', $Address
        $remoteCommands[$Command]
    )

    # A non-zero exit code is handled below, never turned into an exception by PowerShell.
    $PSNativeCommandUseErrorActionPreference = $false

    try {
        # 2>&1 sends standard error into the output too, as error records.
        $lines = & ssh @arguments 2>&1
        $exitCode = $LASTEXITCODE
    } catch [System.Management.Automation.CommandNotFoundException] {
        throw 'The ssh program was not found. Install the OpenSSH client and make sure ssh is on the PATH, then start the run again.'
    }

    # Standard error lines arrive as error records, standard output lines as text.
    if ($exitCode -eq 0) {
        foreach ($line in $lines) {
            if ($line -is [System.Management.Automation.ErrorRecord]) {
                # A warning on success, such as about the key exchange: only traced.
                Write-Verbose "ssh to '$Address': $($line.Exception.Message)"
            } else {
                [string]$line
            }
        }
        return
    }

    $standardError = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        if ($line -is [System.Management.Automation.ErrorRecord]) {
            $standardError.Add($line.Exception.Message)
        }
    }

    # The last line of standard error that is not empty, as one short, safe line: the text can
    # come from the host, so control characters (such as terminal colour codes) are removed.
    $maxDetailLength = 200
    $lastError = @($standardError.Where({ -not [string]::IsNullOrWhiteSpace($_) }))
    if ($lastError.Count -eq 0) {
        $detail = 'ssh gave no reason'
    } else {
        $detail = ($lastError[-1] -replace '\p{Cc}', ' ').Trim() -replace '\Assh: ', ''
        if ($detail.Length -gt $maxDetailLength) {
            $detail = $detail.Substring(0, $maxDetailLength) + '...'
        }
    }
    $allErrors = $standardError -join "`n"

    # ssh uses exit code 255 for its own errors; any other code comes from the remote command.
    if ($exitCode -ne 255) {
        $errorId = 'HeadStartSshCommandFailed'
        $category = 'InvalidResult'
        $reason = "The command $Command on '$Address' ended with exit code $exitCode."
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
