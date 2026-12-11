<#
.SYNOPSIS
    Fetches the OSV record of many vulnerability IDs, each once, several at the same time, with a
    progress bar.
.DESCRIPTION
    Runs Get-HeadStartOsvRecord once for every different ID. IDs are compared exactly, letter case
    included, because OSV IDs are case-sensitive.

    With MaxParallelRequests 1 the records are fetched one after the other in the current
    runspace. With a higher number, ForEach-Object -Parallel fetches up to that many records at
    the same time, each in its own runspace, which loads the HeadStart module itself.

    The progress bar shows how many records are fetched. A failed record never stops the run: it
    keeps its Failed status and reason. The warnings of each request are not passed on, because a
    run can fetch thousands of records; instead there is at most one warning for every failed
    record and one for every record from an older saved answer. Of the errors of the requests,
    such as a cache file that could not be written, the first of each kind is passed on, and a
    warning counts the others. Only an exception that is not about one record stops the run.

    The result is one Dictionary from each ID to the result of Get-HeadStartOsvRecord (Id, Status,
    RetrievedAt, Record and Reason).
.PARAMETER Id
    The vulnerability IDs, such as DEBIAN-CVE-2010-4756: letters, digits, '.', '_' and '-' only,
    starting with a letter or digit. An ID may be given more than once. May be empty.
.PARAMETER MaxParallelRequests
    Number of records fetched at the same time, 1 to 32: the OsvMaxParallelRequests setting.
.PARAMETER ApiUrl
    The address of the OSV API, https only: the OsvApiUrl setting.
.PARAMETER CachePath
    The cache folder: the CachePath setting.
.PARAMETER CacheMaxAgeHours
    Hours an answer in the cache stays fresh, 1 to 720: the CacheMaxAgeHours setting.
.PARAMETER TimeoutSeconds
    Seconds one attempt may take, 1 to 300: the HttpTimeoutSeconds setting.
.PARAMETER MaxAttempts
    Attempts in total, 1 to 10: the HttpMaxAttempts setting.
.PARAMETER RetryDelaySeconds
    The first wait when the source does not say how long, 1 to 60: the HttpRetryDelaySeconds setting.
.PARAMETER MaxRetryWaitSeconds
    The longest wait between two attempts, 1 to 3600: the HttpMaxRetryWaitSeconds setting.
.EXAMPLE
    $http = @{ ApiUrl = 'https://api.osv.dev'; CachePath = 'cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
    $records = Get-HeadStartOsvRecordSet -Id $ids -MaxParallelRequests 8 @http
    $records['DEBIAN-CVE-2010-4756'].Record['upstream']

    Fetches every record, 8 at the same time, and shows the CVE of one of them.
#>
function Get-HeadStartOsvRecordSet {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[string, hashtable]])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z', ErrorMessage = "'{0}' is not a valid OSV ID: use letters, digits, '.', '_' and '-', starting with a letter or digit.")]
        [string[]]$Id,

        [Parameter(Mandatory)]
        [ValidateRange(1, 32)]
        [int]$MaxParallelRequests,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$ApiUrl,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CachePath,

        [Parameter(Mandatory)]
        [ValidateRange(1, 720)]
        [int]$CacheMaxAgeHours,

        [Parameter(Mandatory)]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds,

        [Parameter(Mandatory)]
        [ValidateRange(1, 10)]
        [int]$MaxAttempts,

        [Parameter(Mandatory)]
        [ValidateRange(1, 60)]
        [int]$RetryDelaySeconds,

        [Parameter(Mandatory)]
        [ValidateRange(1, 3600)]
        [int]$MaxRetryWaitSeconds
    )

    $progressActivity = 'Fetching OSV records'

    # Every ID once, in the order it first appears. Ordinal: OSV IDs are case-sensitive.
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $work = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $Id) {
        if ($seen.Add($item)) {
            $work.Add($item)
        }
    }

    $records = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)
    # The script block below runs in a child scope: it changes these objects, it does not replace them.
    $errorsByKind = [ordered]@{}
    $count = @{ HiddenErrors = 0 }

    # Takes the output of one Get-HeadStartOsvRecord call: the result, its errors and its warnings.
    $addOutput = {
        param($Output)
        foreach ($item in $Output) {
            if ($item -is [hashtable]) {
                $records[$item.Id] = $item
            } elseif ($item -is [System.Management.Automation.ErrorRecord]) {
                $kind = $item.FullyQualifiedErrorId
                if ($errorsByKind.Contains($kind)) {
                    $count.HiddenErrors++
                } else {
                    $errorsByKind[$kind] = $item
                    $PSCmdlet.WriteError($item)
                }
            }
            # Warnings are dropped here: the summary below counts the records they were about.
        }
        $done = $records.Count
        $progress = @{
            Activity        = $progressActivity
            Status          = "$done of $($work.Count) record(s) fetched"
            PercentComplete = [int](100 * $done / $work.Count)
        }
        Write-Progress @progress
    }

    if ($work.Count -gt 0) {
        Write-Progress -Activity $progressActivity -Status "0 of $($work.Count) record(s) fetched" -PercentComplete 0
        $settings = @{
            ApiUrl              = $ApiUrl
            CachePath           = $CachePath
            CacheMaxAgeHours    = $CacheMaxAgeHours
            TimeoutSeconds      = $TimeoutSeconds
            MaxAttempts         = $MaxAttempts
            RetryDelaySeconds   = $RetryDelaySeconds
            MaxRetryWaitSeconds = $MaxRetryWaitSeconds
        }

        if ($MaxParallelRequests -eq 1) {
            foreach ($item in $work) {
                # 2>&1 3>&1: the errors and warnings of the request come back as data.
                $output = @(Get-HeadStartOsvRecord -Id $item @settings -ErrorAction Continue 2>&1 3>&1)
                & $addOutput $output
            }
        } else {
            # A new runspace has no HeadStart functions: it loads the module from its own folder,
            # one runspace at a time, as in Invoke-HeadStartCollection.
            $manifestPath = Join-Path -Path $MyInvocation.MyCommand.Module.ModuleBase -ChildPath 'HeadStart.psd1'
            $loadLock = [object]::new()
            # Starting a -Parallel script block costs about 20 ms, so it does not start one per ID.
            # A fixed number of workers takes IDs from one shared queue until it is empty, and
            # sends the result of every record as soon as it has it. ConcurrentQueue can be used
            # by several runspaces at the same time; $using: passes the queue itself.
            $queue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new($work)
            $workerCount = [Math]::Min($MaxParallelRequests, $work.Count)
            1..$workerCount | ForEach-Object -ThrottleLimit $workerCount -Parallel {
                try {
                    $module = Get-Module -Name 'HeadStart'
                    if ($null -eq $module) {
                        $lock = $using:loadLock
                        [System.Threading.Monitor]::Enter($lock)
                        try {
                            $module = Import-Module -Name $using:manifestPath -PassThru -ErrorAction Stop
                        } finally {
                            [System.Threading.Monitor]::Exit($lock)
                        }
                    }
                    $queue = $using:queue
                    $settings = $using:settings
                    $item = $null
                    while ($queue.TryDequeue([ref]$item)) {
                        $output = & $module {
                            param($Id, $Settings)
                            @(Get-HeadStartOsvRecord -Id $Id @Settings -ErrorAction Continue 2>&1 3>&1)
                        } $item $settings
                        [PSCustomObject]@{ Output = $output; Failure = $null }
                    }
                } catch {
                    # -Parallel does not support -ErrorAction, so the error comes back as data.
                    [PSCustomObject]@{ Output = $null; Failure = $_ }
                }
            } | ForEach-Object {
                if ($null -ne $_.Failure) {
                    # Not a failure of one record: stop the whole run, which also stops the
                    # runspaces that are still running.
                    throw $_.Failure
                }
                & $addOutput $_.Output
            }
        }

        Write-Progress -Activity $progressActivity -Completed
    }

    if ($count.HiddenErrors -gt 0) {
        Write-Warning "$($count.HiddenErrors) more error(s) like the ones above were not shown."
    }

    $failed = @($records.Values | Where-Object { $_.Status -eq 'Failed' })
    if ($failed.Count -gt 0) {
        $first = $records[($work | Where-Object { $records[$_].Status -eq 'Failed' } | Select-Object -First 1)]
        Write-Warning "OSV could not give $($failed.Count) of $($work.Count) record(s), such as $($first.Id): $($first.Reason)"
    }

    $stale = @($records.Values | Where-Object { $_.Status -eq 'Stale' })
    if ($stale.Count -gt 0) {
        $oldest = ($stale | Measure-Object -Property RetrievedAt -Minimum).Minimum
        $from = $oldest.ToString('u', [System.Globalization.CultureInfo]::InvariantCulture)
        Write-Warning "OSV could not be reached for $($stale.Count) of $($work.Count) record(s): HeadStart uses saved answers instead, the oldest from $from."
    }

    Write-Output -InputObject $records -NoEnumerate
}
