<#
.SYNOPSIS
    Writes one message to the log file of a run.
.DESCRIPTION
    Adds one line to <LogPath>/HeadStart-<run start as yyyyMMdd-HHmmss>.log: the current time
    (ISO 8601 with milliseconds and time zone offset), the level in capitals and the message.
    Every call with the same run start writes to the same file, so each run has its own log.
    The folder is created when it does not exist; a relative LogPath is read from the current
    location.

    A message is written to the file only when its level is at least as important as
    MinimumLevel (Error, then Warning, then Info, then Verbose). Every line is also sent to the
    verbose stream, so -Verbose shows all of them.

    The message must be text: an object is refused, because PowerShell would turn it into text
    with all its fields, and a field could hold a secret. Line breaks in the message are replaced
    by ' | ', so one message is always one line and cannot add a line that looks like another
    entry.

    When the file cannot be written, the function writes an error and returns; it stops the
    caller only when the caller asks for it with -ErrorAction Stop.
.PARAMETER Level
    How important the message is: Error, Warning, Info or Verbose.
.PARAMETER Message
    The text to log. Must be a string, not an object.
.PARAMETER LogPath
    Folder for the log files, absolute or relative to the current location.
.PARAMETER RunStart
    When the run started. It names the log file, so all messages of one run go to one file.
.PARAMETER MinimumLevel
    Lowest level written to the file: Error, Warning, Info or Verbose.
.EXAMPLE
    Write-HeadStartLog -Level Info -Message 'Run started.' -LogPath 'logs' -RunStart $start -MinimumLevel Info

    Adds a line such as "2026-12-06T10:15:30.123+01:00 [INFO] Run started." to
    logs/HeadStart-20261206-101530.log when $start is 6 December 2026, 10:15:30.
.EXAMPLE
    $log = @{ LogPath = $config.LogPath; RunStart = $start; MinimumLevel = $config.LogLevel }
    Write-HeadStartLog @log -Level Warning -Message 'OSV is unreachable; using the cache.'

    Passes the settings that are the same for every message of a run with splatting.
#>
function Write-HeadStartLog {
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [ValidateSet('Error', 'Warning', 'Info', 'Verbose')]
        [string]$Level,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -is [string] }, ErrorMessage = 'The log message must be text, not an object: an object can hold fields that must not be logged.')]
        [object]$Message,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$LogPath,

        [Parameter(Mandatory)]
        [DateTimeOffset]$RunStart,

        [Parameter(Mandatory)]
        [ValidateSet('Error', 'Warning', 'Info', 'Verbose')]
        [string]$MinimumLevel
    )

    # The rank of each level: the lower the number, the more important the message.
    $rank = @{ Error = 0; Warning = 1; Info = 2; Verbose = 3 }

    $singleLine = $Message -replace '\r\n|\r|\n', ' | '
    $timestamp = [DateTimeOffset]::Now.ToString("yyyy-MM-dd'T'HH:mm:ss.fffzzz", [cultureinfo]::InvariantCulture)
    $line = "$timestamp [$($Level.ToUpperInvariant())] $singleLine"

    Write-Verbose -Message $line

    if ($rank[$Level] -gt $rank[$MinimumLevel]) {
        return
    }

    # Resolves a relative path from the current PowerShell location; .NET would use the
    # process working directory, which can be a different folder.
    $folder = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($LogPath)
    $fileName = 'HeadStart-{0}.log' -f $RunStart.ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture)
    $file = Join-Path -Path $folder -ChildPath $fileName

    try {
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
            $null = New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop
        }
        Add-Content -LiteralPath $file -Value $line -Encoding utf8NoBOM -ErrorAction Stop
    } catch {
        $writeError = @{
            Message      = "HeadStart could not write to log file '$file': $($_.Exception.Message) Check that LogPath is a folder you may write to."
            Category     = 'WriteError'
            ErrorId      = 'HeadStartLogWriteFailed'
            TargetObject = $file
        }
        Write-Error @writeError
    }
}
