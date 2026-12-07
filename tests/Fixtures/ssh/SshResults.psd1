# Real results of OpenSSH for Windows 9.5p2, captured on 2026-12-07 against a Debian 12 test container
# with -o BatchMode=yes. Host names and file paths are replaced by example values.
# Output: the standard output lines. Error: the standard error lines. ExitCode: the exit code of ssh.
@{
    Success             = @{
        ExitCode = 0
        Output   = @(
            'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"'
            'NAME="Debian GNU/Linux"'
            'VERSION_ID="12"'
            'VERSION="12 (bookworm)"'
            'VERSION_CODENAME=bookworm'
            'ID=debian'
            'HOME_URL="https://www.debian.org/"'
            'SUPPORT_URL="https://www.debian.org/support"'
            'BUG_REPORT_URL="https://bugs.debian.org/"'
        )
        Error    = @()
    }

    # A key that is not in authorized_keys.
    LoginWrongKey       = @{
        ExitCode = 255
        Output   = @()
        Error    = @('scanuser@host01.example.test: Permission denied (publickey).')
    }

    # A user that does not exist on the host.
    LoginWrongUser      = @{
        ExitCode = 255
        Output   = @()
        Error    = @('otheruser@host01.example.test: Permission denied (publickey).')
    }

    # No entry for the host in known_hosts.
    HostKeyUnknown      = @{
        ExitCode = 255
        Output   = @()
        Error    = @('Host key verification failed.')
    }

    # known_hosts holds another key for the host.
    HostKeyChanged      = @{
        ExitCode = 255
        Output   = @()
        Error    = @(
            '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@'
            '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @'
            '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@'
            'IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!'
            'Someone could be eavesdropping on you right now (man-in-the-middle attack)!'
            'It is also possible that a host key has just been changed.'
            'The fingerprint for the ED25519 key sent by the remote host is'
            'SHA256:xQVjfVVZ1qzKSC0k/eCvcmjlG2oJxKQ2VtOfVVvKmQg.'
            'Please contact your system administrator.'
            'Add correct host key in C:\\Users\\scanuser\\.ssh\\known_hosts to get rid of this message.'
            'Offending ED25519 key in C:\\Users\\scanuser\\.ssh\\known_hosts:1'
            'Host key for [host01.example.test]:2222 has changed and you have requested strict checking.'
            'Host key verification failed.'
        )
    }

    # Nothing listens on the port.
    ConnectionRefused   = @{
        ExitCode = 255
        Output   = @()
        Error    = @('banner exchange: Connection to UNKNOWN port -1: Connection refused')
    }

    # No answer within ConnectTimeout.
    ConnectionTimedOut  = @{
        ExitCode = 255
        Output   = @()
        Error    = @('ssh: connect to host 192.0.2.1 port 22: Connection timed out')
    }

    NameNotResolved     = @{
        ExitCode = 255
        Output   = @()
        Error    = @('ssh: Could not resolve hostname host01.example.invalid: No such host is known. ')
    }

    # The login worked, the remote command failed: ssh returns the exit code of the command.
    RemoteCommandFailed = @{
        ExitCode = 1
        Output   = @()
        Error    = @('cat: /etc/no-such-file: No such file or directory')
    }
}
