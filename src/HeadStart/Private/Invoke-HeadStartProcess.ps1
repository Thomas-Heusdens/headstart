<#
.SYNOPSIS
    Runs a program with a time limit and returns its output lines, error lines and exit code.
.DESCRIPTION
    Starts the program directly (no shell), passes each argument as it is, and gives the program
    an empty standard input, so it can never wait for someone to type. Standard output and
    standard error are read as UTF-8 at the same time, so a program that writes a lot to both
    can never block.

    When the program is still running after TimeoutSeconds, it is stopped together with every
    process it started, and the result has TimedOut set to $true, ExitCode $null and no output.
    The program never keeps running after this function returns.

    The result is a hashtable with:
    - Output: the standard output lines (string[], empty when there are none);
    - Error: the standard error lines (string[], empty when there are none);
    - ExitCode: the exit code, or $null when the program was stopped;
    - TimedOut: $true when the program was stopped at the time limit.

    A program that cannot be found throws a CommandNotFoundException; a file that cannot be
    started as a program throws an error. Both are problems of this computer, not of a host.
.PARAMETER FilePath
    Name of the program on the PATH, such as ssh, or the path to it.
.PARAMETER ArgumentList
    The arguments, one string each. They are passed without a shell, so spaces, quotes and
    other special characters reach the program unchanged. Default: no arguments.
.PARAMETER TimeoutSeconds
    The most seconds the program may run, 1 to 600.
.EXAMPLE
    Invoke-HeadStartProcess -FilePath 'ssh' -ArgumentList '-V' -TimeoutSeconds 5

    Returns a hashtable whose Error holds the version line of the ssh client, and ExitCode 0.
#>
function Invoke-HeadStartProcess {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$FilePath,

        [ValidateNotNull()]
        [AllowEmptyCollection()]
        [string[]]$ArgumentList = @(),

        [Parameter(Mandatory)]
        [ValidateRange(1, 600)]
        [int]$TimeoutSeconds
    )

    $application = Get-Command -Name $FilePath -CommandType Application -ErrorAction Ignore | Select-Object -First 1
    if ($null -eq $application) {
        $message = "The program '$FilePath' was not found. Install it and make sure it is on the PATH."
        throw [System.Management.Automation.CommandNotFoundException]::new($message)
    }

    # Adapted from [R49], see docs/REFERENCES.md
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new($application.Source)
    foreach ($argument in $ArgumentList) {
        # Each argument is escaped by .NET itself; no command line is built by hand.
        $startInfo.ArgumentList.Add($argument)
    }
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $startInfo.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)

    # Text to lines: a final line break does not start another line.
    $toLines = {
        param ([string]$Text)
        $lines = [System.Collections.Generic.List[string]]::new()
        if ($Text.Length -gt 0) {
            $lines.AddRange([string[]]($Text -split '\r?\n'))
            if ($lines[-1] -eq '') {
                $lines.RemoveAt($lines.Count - 1)
            }
        }
        , $lines.ToArray()
    }

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    $started = $false
    try {
        try {
            $started = $process.Start()
        } catch {
            throw "The program '$($application.Source)' could not be started: $($_.Exception.GetBaseException().Message)"
        }

        # An empty standard input: the program reads end of input at once.
        $process.StandardInput.Close()

        # Both streams are read in the background, so neither can fill up and block the program.
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()

        # One time limit for the program and for reading the rest of its output.
        $timeLimit = [timespan]::FromSeconds($TimeoutSeconds)
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $finished = $process.WaitForExit($timeLimit)
        if ($finished) {
            $remaining = $timeLimit - $stopwatch.Elapsed
            if ($remaining -lt [timespan]::Zero) {
                $remaining = [timespan]::Zero
            }
            $finished = [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($outputTask, $errorTask), $remaining)
        }

        if (-not $finished) {
            Write-Verbose -Message "'$($application.Source)' did not finish within $TimeoutSeconds second(s) and was stopped."
            return @{
                Output   = [string[]]@()
                Error    = [string[]]@()
                ExitCode = $null
                TimedOut = $true
            }
        }

        @{
            Output   = & $toLines $outputTask.Result
            Error    = & $toLines $errorTask.Result
            ExitCode = $process.ExitCode
            TimedOut = $false
        }
    } finally {
        # Also on a time-out or when the run is stopped: never leave the program running.
        if ($started -and -not $process.HasExited) {
            # Adapted from [R50], see docs/REFERENCES.md
            $process.Kill($true)
            $process.WaitForExit()
        }
        $process.Dispose()
    }
}
