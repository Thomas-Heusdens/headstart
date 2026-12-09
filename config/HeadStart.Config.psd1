# HeadStart settings. Every setting is optional: one that is left out gets the value shown here.
# Only the settings below are allowed. Never put passwords, API keys or other secrets in this file.
@{
    # SSH port for a host that has no port of its own. A whole number from 1 to 65535.
    DefaultPort           = 22

    # Folder for the log files, absolute or relative to the current location. One file per run.
    LogPath               = 'logs'

    # Lowest level written to the log: Error, Warning, Info or Verbose.
    LogLevel              = 'Info'

    # Seconds to wait for a host name lookup, for the SSH port check and for an SSH connection.
    # A whole number from 1 to 60.
    ConnectTimeoutSeconds = 5

    # Seconds one command on a host may take in total, the SSH connection included. When the
    # time is up, the command is stopped and the host gets a status with the reason.
    # A whole number from 5 to 600, and at least ConnectTimeoutSeconds.
    CommandTimeoutSeconds = 60

    # Number of hosts whose packages are collected at the same time. 1 collects the hosts one
    # after the other. A whole number from 1 to 64.
    MaxParallelHosts      = 10
}
