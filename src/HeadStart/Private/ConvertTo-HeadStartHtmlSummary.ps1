<#
.SYNOPSIS
    Writes the summary of a run as a piece of HTML, in plain language.
.DESCRIPTION
    Returns one <section> for a reader without security knowledge:
    - two sentences: how many hosts were scanned, and what was found and what to do first;
    - every actively exploited vulnerability without a known fix, by name, if there is one;
    - the key numbers. A vulnerability on several hosts counts once;
    - the hosts that were not scanned, with the reason;
    - the state and the age of the data of each data source.

    What is not known is always named: hosts that were not scanned, packages that could not be
    checked, and vulnerabilities that were not checked against the CISA KEV catalog. Without a
    checked package, the text says that nothing is known, not that nothing was found.

    The age of the data is counted from the start of the run, and dates and numbers do not
    follow the language settings of the computer, so the same run always gives the same text.
    All text from outside HeadStart is HTML-encoded.
.PARAMETER RunResult
    The HeadStart.RunResult object of the run.
.EXAMPLE
    $html = ConvertTo-HeadStartHtmlSummary -RunResult $result

    Returns the summary as text that starts with <section id="summary">.
#>
function ConvertTo-HeadStartHtmlSummary {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.RunResult')]
        [PSCustomObject]$RunResult
    )

    # '1 host' or '2 hosts'.
    $count = {
        param([int]$Number, [string]$Singular, [string]$Plural)
        if ($Number -eq 1) { "1 $Singular" } else { "$Number $Plural" }
    }

    # Every time is shown in the time zone of the start of the run.
    $formatTime = {
        param([DateTimeOffset]$Time)
        $Time.ToOffset($RunResult.Start.Offset).ToString("yyyy-MM-dd HH:mm '(UTC'zzz')'", [cultureinfo]::InvariantCulture)
    }

    # Counts each vulnerability once, by its CVE, or by its OSV IDs when it has no CVE.
    $ordinal = [System.StringComparer]::Ordinal
    $vulnerabilities = [System.Collections.Generic.HashSet[string]]::new($ordinal)
    $withoutFix = [System.Collections.Generic.HashSet[string]]::new($ordinal)
    $withoutCvss = [System.Collections.Generic.HashSet[string]]::new($ordinal)
    $exploited = [System.Collections.Generic.HashSet[string]]::new($ordinal)
    $kevUnknown = [System.Collections.Generic.HashSet[string]]::new($ordinal)

    # Counts each host and each package once, by identity.
    $byIdentity = [System.Collections.Generic.ReferenceEqualityComparer]::Instance
    $vulnerableHosts = [System.Collections.Generic.HashSet[object]]::new($byIdentity)
    $notAssessed = [System.Collections.Generic.HashSet[object]]::new($byIdentity)

    # Actively exploited and no fix known: 'CVE (source package)' -> its hosts. [ordered] keeps
    # the order of the findings, so the most urgent one comes first.
    $urgentHosts = [ordered]@{}

    # Add returns whether the value was new; $null = keeps that out of the function's output.
    foreach ($finding in $RunResult.Findings) {
        if ($finding.Status -ne 'Vulnerable') {
            $null = $notAssessed.Add($finding.Package)
            continue
        }

        $id = if ($null -ne $finding.Cve) { $finding.Cve } else { $finding.OsvIds -join ' ' }
        $null = $vulnerabilities.Add($id)
        $null = $vulnerableHosts.Add($finding.Package.Host)
        if ($null -eq $finding.FixedVersion) {
            $null = $withoutFix.Add($id)
        }
        if ($null -eq $finding.Cvss) {
            $null = $withoutCvss.Add($id)
        }
        if ($finding.OnKev -eq 'Yes') {
            $null = $exploited.Add($id)
            if ($null -eq $finding.FixedVersion) {
                $name = "$id ($($finding.Package.SourceName))"
                if (-not $urgentHosts.Contains($name)) {
                    $urgentHosts[$name] = [System.Collections.Generic.HashSet[object]]::new($byIdentity)
                }
                $null = $urgentHosts[$name].Add($finding.Package.Host)
            }
        } elseif ($finding.OnKev -ne 'No') {
            $null = $kevUnknown.Add($id)
        }
    }
    $kevUnknown.ExceptWith($exploited)

    $updates = @($RunResult.Actions | Where-Object { $_.Type -eq 'Update' })
    $failedHosts = @($RunResult.Hosts | Where-Object { $_.Status -ne 'Ready' })
    $packagesChecked = $RunResult.Packages.Count - $notAssessed.Count

    # The first sentence: what was scanned.
    $coverage = "The scan of $(& $formatTime $RunResult.Start) checked $($RunResult.HostsScanned) of $(& $count $RunResult.HostsTotal 'host' 'hosts')."
    if ($failedHosts.Count -gt 0) {
        $coverage += " $(& $count $failedHosts.Count 'host' 'hosts') could not be scanned, so nothing is known about $(if ($failedHosts.Count -eq 1) { 'it' } else { 'them' })."
    }

    # The second sentence: what was found, and what to do first.
    if ($vulnerabilities.Count -gt 0) {
        $result = "$(& $count $vulnerabilities.Count 'known vulnerability was' 'known vulnerabilities were') found on $(& $count $vulnerableHosts.Count 'host' 'hosts')."
        if ($exploited.Count -gt 0) {
            $result += " $(& $count $exploited.Count 'of these is' 'of these are') known to be actively exploited."
        }
        if ($updates.Count -gt 0) {
            $first = $updates[0]
            $result += " First update to install: $($first.SourceName) to version $($first.TargetVersion) on $(& $count $first.Hosts.Count 'host' 'hosts') ($($first.Ecosystem))."
        } else {
            $result += ' No fix is known yet, so reduce the risk another way.'
        }
    } elseif ($packagesChecked -gt 0) {
        $result = "No known vulnerabilities were found in the $(& $count $packagesChecked 'package' 'packages') that could be checked."
    } else {
        $result = 'No package could be checked, so nothing is known about vulnerabilities.'
    }

    # What an update cannot solve yet, but is attacked now.
    $urgent = ''
    if ($urgentHosts.Count -gt 0) {
        $items = foreach ($name in $urgentHosts.Keys) {
            "$name on $(& $count $urgentHosts[$name].Count 'host' 'hosts')"
        }
        $urgent = "Actively exploited and no patch yet: $($items -join '; ')."
        # Without any update, the second sentence already gives this advice.
        if ($updates.Count -gt 0) {
            $urgent += ' Reduce the risk another way.'
        }
    }

    $kevText = "$($exploited.Count)"
    if ($kevUnknown.Count -gt 0) {
        $kevText += " ($($kevUnknown.Count) not checked)"
    }
    $numbers = [ordered]@{
        'Hosts scanned'                            = "$($RunResult.HostsScanned) of $($RunResult.HostsTotal)"
        'Hosts with a known vulnerability'         = $vulnerableHosts.Count
        'Known vulnerabilities'                    = $vulnerabilities.Count
        'Actively exploited (CISA KEV)'            = $kevText
        'Updates to install'                       = $updates.Count
        'Vulnerabilities without a known fix'      = $withoutFix.Count
        'Vulnerabilities without a severity score' = $withoutCvss.Count
        'Packages that could not be checked'       = "$($notAssessed.Count) of $($RunResult.Packages.Count)"
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('<section id="summary">')
    $lines.Add('<h2>Summary</h2>')
    $lines.Add("<p>$([System.Net.WebUtility]::HtmlEncode($coverage))</p>")
    $lines.Add("<p>$([System.Net.WebUtility]::HtmlEncode($result))</p>")
    if ($urgent) {
        $lines.Add("<p>$([System.Net.WebUtility]::HtmlEncode($urgent))</p>")
    }
    $lines.Add('<dl>')
    foreach ($label in $numbers.Keys) {
        $lines.Add("<div><dt>$label</dt><dd>$($numbers[$label])</dd></div>")
    }
    $lines.Add('</dl>')

    # ConvertTo-Html encodes the value of every cell. It does not encode the column names, so
    # those are always fixed text.
    $lines.Add('<h3>Hosts not scanned</h3>')
    if ($failedHosts.Count -gt 0) {
        $problems = @{
            NameNotResolved = 'Host name not found'
            PortUnreachable = 'SSH port not reachable'
            LoginFailed     = 'Login failed'
            NotSupported    = 'Operating system not supported'
            CollectFailed   = 'Package list could not be read'
        }
        $rows = foreach ($failedHost in $failedHosts) {
            [PSCustomObject]@{
                Host    = $failedHost.Address
                Port    = $failedHost.Port
                Problem = $problems[$failedHost.Status]
                Reason  = $failedHost.Reason
            }
        }
        $lines.AddRange([string[]]@($rows | ConvertTo-Html -Fragment))
    } else {
        $lines.Add('<p>Every host was scanned.</p>')
    }

    $lines.Add('<h3>Age of the data</h3>')
    if ($RunResult.Sources.Count -gt 0) {
        $states = @{ Fresh = 'Up to date'; Stale = 'Out of date'; Unavailable = 'No data' }
        $rows = foreach ($source in $RunResult.Sources) {
            $retrieved = ''
            $age = ''
            if ($null -ne $source.RetrievedAt) {
                $retrieved = & $formatTime $source.RetrievedAt
                $elapsed = $RunResult.Start - $source.RetrievedAt
                $age = if ($elapsed -lt [timespan]::Zero) {
                    'fetched during the scan'
                } elseif ($elapsed.TotalMinutes -lt 1) {
                    'less than a minute'
                } elseif ($elapsed.TotalHours -lt 1) {
                    & $count $elapsed.Minutes 'minute' 'minutes'
                } elseif ($elapsed.TotalDays -lt 1) {
                    & $count $elapsed.Hours 'hour' 'hours'
                } else {
                    & $count $elapsed.Days 'day' 'days'
                }
            }
            [PSCustomObject]@{
                Source      = $source.Name
                Status      = $states[$source.Status]
                'Data from' = $retrieved
                Age         = $age
                Reason      = $source.Reason
            }
        }
        $lines.AddRange([string[]]@($rows | ConvertTo-Html -Fragment))
    } else {
        $lines.Add('<p>No data source was asked.</p>')
    }
    $lines.Add('</section>')

    # Always a line feed, also on Windows, so the text is the same on every computer.
    $lines -join "`n"
}
