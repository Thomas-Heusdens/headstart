<#
.SYNOPSIS
    Finds the known vulnerabilities on a list of Linux servers and reports which update to install
    first.
.DESCRIPTION
    Runs HeadStart from start to end:
    1. Reads the settings, checks the log and report folders, and reads the host list.
    2. Checks every host: name, SSH port, login and operating system.
    3. Collects the installed packages of every host that is ready, over SSH. Nothing is
       installed or changed on a host.
    4. Asks OSV which package versions have a known vulnerability.
    5. Adds the CVSS score of the NVD, the CISA catalog of actively exploited vulnerabilities, and
       the priority score.
    6. Ranks the findings and groups them into one list of actions.
    7. Writes an HTML report and a CSV report.

    A problem with the settings, the folders or the host list stops the run before the first host
    is contacted. After that, a host or a data source that fails does not stop the run: it is
    shown, it is in the log, and the HTML report says what is missing. Only a missing ssh program
    stops the run, because then no host can be checked.

    The status of every host and the place of the reports and the log are shown on the screen.
    These lines go to the information stream, so -InformationAction Ignore hides them, for
    example in a scheduled run. The log also holds every warning and error.
.PARAMETER HostListPath
    The CSV file with the hosts: the columns Address and User, and optionally Port. It never holds
    a password; ssh logs in with your SSH key.
.PARAMETER Delimiter
    The character between the values in the host list: ',' (default) or ';'.
.PARAMETER ConfigPath
    The configuration file (.psd1). Leave it out to use the default settings.
.PARAMETER Setting
    Settings that win over the configuration file, as a hashtable with the names in that file.
.PARAMETER PassThru
    Also returns the HeadStart.RunResult object, with the hosts, packages, findings, actions and
    data sources of the run.
.EXAMPLE
    Invoke-HeadStart -HostListPath 'hosts.local.csv'

    Scans the hosts in the list with the default settings and writes the reports to the folder
    reports.
.EXAMPLE
    Invoke-HeadStart -HostListPath 'hosts.local.csv' -ConfigPath 'config/HeadStart.Config.psd1' -Setting @{ ReportPath = 'D:/reports'; MaxParallelHosts = 20 }

    Uses the settings in the file, with another report folder and more hosts at the same time.
.EXAMPLE
    $result = Invoke-HeadStart -HostListPath 'hosts.local.csv' -PassThru
    $result.Actions | Select-Object -First 5 -Property Score, SourceName, TargetVersion

    Shows the five most urgent actions in the console.
#>
function Invoke-HeadStart {
    [CmdletBinding()]
    [OutputType('HeadStart.RunResult')]
    param (
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('\.csv$', ErrorMessage = "'{0}' is not a .csv file.")]
        [string]$HostListPath,

        [ValidateSet(',', ';')]
        [string]$Delimiter = ',',

        [ValidateNotNullOrEmpty()]
        [ValidatePattern('\.psd1$', ErrorMessage = "'{0}' is not a .psd1 file.")]
        [string]$ConfigPath,

        [ValidateNotNull()]
        [hashtable]$Setting = @{},

        [switch]$PassThru
    )

    $start = [DateTimeOffset]::Now
    # Information messages are hidden by default. Here they are the output for the user, so they
    # are shown, unless the caller chooses with -InformationAction.
    if (-not $PSBoundParameters.ContainsKey('InformationAction')) {
        $InformationPreference = 'Continue'
    }

    # Step 1: the settings, the folders and the host list. A problem here stops the run.
    $configSource = @{ Override = $Setting }
    if ($PSBoundParameters.ContainsKey('ConfigPath')) {
        $configSource['Path'] = $ConfigPath
    }
    $config = Import-HeadStartConfig @configSource
    Initialize-HeadStartFolder -Path $config.LogPath -SettingName 'LogPath'
    Initialize-HeadStartFolder -Path $config.ReportPath -SettingName 'ReportPath'

    $log = @{ LogPath = $config.LogPath; RunStart = $start; MinimumLevel = $config.LogLevel }
    Write-HeadStartLog @log -Level Info -Message 'The run started.'

    try {
        # 2>&1 3>&1 on a step: its errors and warnings go to Receive-HeadStartOutput too, which
        # writes them to the log and shows them.
        $listedHosts = @(Import-HeadStartHostList -Path $HostListPath -DefaultPort $config.DefaultPort -Delimiter $Delimiter 2>&1 3>&1 |
                Receive-HeadStartOutput @log)

        # Step 2: check the hosts, one by one.
        $checkSettings = @{
            TimeoutSeconds        = $config.ConnectTimeoutSeconds
            CommandTimeoutSeconds = $config.CommandTimeoutSeconds
            SshConfigPath         = $config.SshConfigPath
        }
        $progressActivity = 'Checking hosts'
        $checkedHosts = [System.Collections.Generic.List[psobject]]::new($listedHosts.Count)
        try {
            foreach ($listedHost in $listedHosts) {
                $progress = @{
                    Activity         = $progressActivity
                    Status           = "$($checkedHosts.Count) of $($listedHosts.Count) host(s) checked"
                    PercentComplete  = [int](100 * $checkedHosts.Count / $listedHosts.Count)
                    CurrentOperation = "Now: $($listedHost.Address)"
                }
                Write-Progress @progress
                $checkedHosts.Add((Test-HeadStartHost -InputObject $listedHost @checkSettings 2>&1 3>&1 |
                            Receive-HeadStartOutput @log))
            }
        } finally {
            Write-Progress -Activity $progressActivity -Completed
        }

        # Step 3: collect the packages of the hosts that are ready.
        $collectSettings = @{
            MaxParallelHosts      = $config.MaxParallelHosts
            ConnectTimeoutSeconds = $config.ConnectTimeoutSeconds
            CommandTimeoutSeconds = $config.CommandTimeoutSeconds
            SshConfigPath         = $config.SshConfigPath
        }
        $collection = Invoke-HeadStartCollection -InputObject $checkedHosts @collectSettings 2>&1 3>&1 | Receive-HeadStartOutput @log

        # The status of a host is final now: a collection that fails changes it.
        $readyCount = @($collection.Hosts | Where-Object { $_.Status -eq 'Ready' }).Count
        $noun = if ($listedHosts.Count -eq 1) { 'host' } else { 'hosts' }
        Write-Information -MessageData "$readyCount of $($listedHosts.Count) $noun scanned:"
        $names = $collection.Hosts | ForEach-Object { "$($_.Address):$($_.Port)" }
        $width = ($names | Measure-Object -Property Length -Maximum).Maximum
        foreach ($scannedHost in $collection.Hosts) {
            $name = "$($scannedHost.Address):$($scannedHost.Port)"
            if ($scannedHost.Status -eq 'Ready') {
                Write-Information -MessageData "  $($name.PadRight($width))  Ready ($($scannedHost.Ecosystem))"
                Write-HeadStartLog @log -Level Info -Message "Host ${name}: Ready ($($scannedHost.Ecosystem))."
            } else {
                Write-Information -MessageData "  $($name.PadRight($width))  $($scannedHost.Status): $($scannedHost.Reason)"
                Write-HeadStartLog @log -Level Warning -Message "Host ${name}: $($scannedHost.Status). $($scannedHost.Reason)"
            }
        }
        Write-HeadStartLog @log -Level Info -Message "Collected $($collection.Packages.Count) package(s) from $readyCount host(s)."

        # Step 4: the known vulnerabilities of the packages.
        $osvRequest = @{
            ApiUrl              = $config.OsvApiUrl
            BatchSize           = $config.OsvBatchSize
            MaxParallelRequests = $config.OsvMaxParallelRequests
            CachePath           = $config.CachePath
            CacheMaxAgeHours    = $config.CacheMaxAgeHours
            TimeoutSeconds      = $config.HttpTimeoutSeconds
            MaxAttempts         = $config.HttpMaxAttempts
            RetryDelaySeconds   = $config.HttpRetryDelaySeconds
            MaxRetryWaitSeconds = $config.HttpMaxRetryWaitSeconds
        }
        $matching = Invoke-HeadStartOsvMatching -Package $collection.Packages @osvRequest 2>&1 3>&1 | Receive-HeadStartOutput @log

        # Step 5: the CVSS score, the KEV status and the priority score.
        $enriched = Invoke-HeadStartEnrichment -Finding $matching.Findings -Config $config 2>&1 3>&1 | Receive-HeadStartOutput @log

        # Without packages OSV is not asked, so it has no source.
        $sources = @($matching.Source; $enriched.Sources) | Where-Object { $null -ne $_ }
        foreach ($source in $sources) {
            if ($source.Status -eq 'Fresh') {
                Write-HeadStartLog @log -Level Info -Message "Source $($source.Name): Fresh."
            } else {
                Write-HeadStartLog @log -Level Warning -Message "Source $($source.Name): $($source.Status). $($source.Reason)"
            }
        }

        # Step 6: the order of the findings and the action list. The reports keep this order.
        $findings = Get-HeadStartRanking -Finding $enriched.Findings
        $actions = Get-HeadStartActionList -Finding $findings
        Write-HeadStartLog @log -Level Info -Message "Found $($findings.Count) finding(s), grouped into $($actions.Count) action(s)."

        $content = @{
            Hosts    = $collection.Hosts
            Packages = $collection.Packages
            Findings = $findings
            Actions  = $actions
            Sources  = @($sources)
        }
        $result = New-HeadStartRunResult -Start $start -End ([DateTimeOffset]::Now) @content

        # Step 7: the reports. When one cannot be written, the other one still is.
        $reports = @(
            Export-HeadStartHtmlReport -RunResult $result -ReportPath $config.ReportPath -MaxFindings $config.HtmlMaxFindings 2>&1 3>&1
            Export-HeadStartCsvReport -RunResult $result -ReportPath $config.ReportPath -Delimiter $config.CsvDelimiter 2>&1 3>&1
        ) | Receive-HeadStartOutput @log
        foreach ($report in $reports) {
            Write-Information -MessageData "Report: $($report.FullName)"
            Write-HeadStartLog @log -Level Info -Message "Wrote the report '$($report.FullName)'."
        }

        Write-HeadStartLog @log -Level Info -Message 'The run ended.'
        $logFile = Join-Path -Path $PSCmdlet.GetUnresolvedProviderPathFromPSPath($config.LogPath) -ChildPath "HeadStart-$($start.ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture)).log"
        # With LogLevel Error or Warning, a run without problems has no log file.
        if (Test-Path -LiteralPath $logFile -PathType Leaf) {
            Write-Information -MessageData "Log:    $logFile"
        }

        if ($PassThru) {
            $result
        }
    } catch {
        # Continue: a log that cannot be written must not hide why the run stopped.
        Write-HeadStartLog @log -Level Error -Message "The run stopped: $($_.Exception.Message)" -ErrorAction Continue
        throw
    }
}
