<#
.SYNOPSIS
    Finds the known vulnerabilities of the collected packages with OSV.
.DESCRIPTION
    Turns the packages into HeadStart.Finding objects, in four steps:
    1. Group-HeadStartPackageVersion makes one lookup key per ecosystem, source package and
       source version, so a version installed on many hosts is looked up once.
    2. Invoke-HeadStartOsvQueryBatch asks OSV which records affect each version. For the versions
       with no record, it asks again without the version, to find out whether OSV knows the
       package at all.
    3. Get-HeadStartOsvRecordSet fetches every record once, and ConvertFrom-HeadStartOsvRecord
       reads its CVEs and fixed version for the version.
    4. Every package of a key gets the findings of that key.

    Each package version ends up in one of three states:
    - Vulnerable: one finding per CVE, with every OSV record that names it and the highest
      fixed version any of them names. A record without a CVE, or one that could not be
      fetched, gives one finding without a CVE, with the record ID in OsvIds.
    - Not vulnerable: OSV knows the package but lists no record for this version. No finding.
    - Not assessed: OSV could not be asked, or has no record of the package at all (it was never
      reported, or OSV does not track it). One NotAssessed finding with the reason.

    The result is one hashtable with Findings (a List, in the order of the lookup keys and then
    of the packages) and Source: the HeadStart.Source of OSV, set by the answers that were used.
    It is Unavailable when no package version got an answer, Stale when an older saved answer was
    used, and Fresh otherwise; RetrievedAt is the time of the oldest answer used. Without
    packages, OSV is not asked and Source is $null.
.PARAMETER Package
    The collected HeadStart.Package objects. May be empty.
.PARAMETER ApiUrl
    The address of the OSV API, https only: the OsvApiUrl setting.
.PARAMETER BatchSize
    The most package versions in one request, 1 to 1000: the OsvBatchSize setting.
.PARAMETER MaxParallelRequests
    The number of records fetched at the same time, 1 to 32: the OsvMaxParallelRequests setting.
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
    $osv = @{ ApiUrl = 'https://api.osv.dev'; BatchSize = 1000; MaxParallelRequests = 8 }
    $http = @{ CachePath = 'cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
    $result = Invoke-HeadStartOsvMatching -Package $collection.Packages @osv @http
    $result.Findings | Group-Object Status

    Finds the vulnerabilities of the collected packages and counts the findings per status.
#>
function Invoke-HeadStartOsvMatching {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('HeadStart.Package')]
        [object[]]$Package,

        [Parameter(Mandatory)]
        [ValidateScript({ $_.IsAbsoluteUri -and $_.Scheme -eq 'https' }, ErrorMessage = "'{0}' is not an absolute https address. HeadStart only sends requests over https.")]
        [uri]$ApiUrl,

        [Parameter(Mandatory)]
        [ValidateRange(1, 1000)]
        [int]$BatchSize,

        [Parameter(Mandatory)]
        [ValidateRange(1, 32)]
        [int]$MaxParallelRequests,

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

    $findings = [System.Collections.Generic.List[psobject]]::new()
    $keys = Group-HeadStartPackageVersion -Package $Package
    if ($keys.Count -eq 0) {
        return @{ Findings = $findings; Source = $null }
    }

    $http = @{
        ApiUrl              = $ApiUrl
        CachePath           = $CachePath
        CacheMaxAgeHours    = $CacheMaxAgeHours
        TimeoutSeconds      = $TimeoutSeconds
        MaxAttempts         = $MaxAttempts
        RetryDelaySeconds   = $RetryDelaySeconds
        MaxRetryWaitSeconds = $MaxRetryWaitSeconds
    }

    # Every answer that was used (not Failed), for the state of the source at the end.
    $used = [System.Collections.Generic.List[hashtable]]::new()

    # Step 2: which records affect each version. Versions without a record are asked again
    # without the version; IDs of the others are collected once each for step 3.
    Write-Verbose "Asking OSV about $($keys.Count) package version(s)."
    $answers = Invoke-HeadStartOsvQueryBatch -LookupKey $keys -BatchSize $BatchSize @http
    $withoutMatch = [System.Collections.Generic.List[hashtable]]::new()
    $ids = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $firstReason = $null
    foreach ($answer in $answers) {
        if ($answer.Status -eq 'Failed') {
            if ($null -eq $firstReason) {
                $firstReason = $answer.Reason
            }
            continue
        }
        $used.Add($answer)
        if ($answer.VulnIds.Count -eq 0) {
            $withoutMatch.Add($answer.Key)
        }
        foreach ($id in $answer.VulnIds) {
            if ($seen.Add($id)) {
                $ids.Add($id)
            }
        }
    }

    # The answer without the version, per lookup key. The keys are hashtables, so they are
    # compared as objects: the answer refers to the same key object that was asked about.
    $knownByKey = [System.Collections.Generic.Dictionary[object, hashtable]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    if ($withoutMatch.Count -gt 0) {
        Write-Verbose "Asking OSV whether it knows $($withoutMatch.Count) package(s) without a record for their version."
        foreach ($answer in (Invoke-HeadStartOsvQueryBatch -LookupKey $withoutMatch -BatchSize $BatchSize -WithoutVersion @http)) {
            $knownByKey[$answer.Key] = $answer
            if ($answer.Status -ne 'Failed') {
                $used.Add($answer)
            }
        }
    }

    # Step 3: every record once.
    $records = [System.Collections.Generic.Dictionary[string, hashtable]]::new([StringComparer]::Ordinal)
    if ($ids.Count -gt 0) {
        Write-Verbose "Fetching $($ids.Count) OSV record(s)."
        $records = Get-HeadStartOsvRecordSet -Id $ids.ToArray() -MaxParallelRequests $MaxParallelRequests @http
        foreach ($record in $records.Values) {
            if ($record.Status -ne 'Failed') {
                $used.Add($record)
            }
        }
    }

    # Step 4: the findings, in the order of the lookup keys.
    foreach ($answer in $answers) {
        $key = $answer.Key
        $version = "version $($key.Version) of source package '$($key.Name)' in $($key.Ecosystem)"

        # Not assessed: one finding per package with the reason.
        $explanation = $null
        if ($answer.Status -eq 'Failed') {
            $explanation = "OSV could not be asked about ${version}: $($answer.Reason)"
        } elseif ($answer.VulnIds.Count -eq 0) {
            $known = $knownByKey[$key]
            if ($known.Status -eq 'Failed') {
                $explanation = "OSV lists no vulnerability for $version, but could not be asked whether it knows the package: $($known.Reason)"
            } elseif ($known.VulnIds.Count -eq 0) {
                $explanation = "OSV has no record of source package '$($key.Name)' in $($key.Ecosystem): it was never reported, or OSV does not track it (for example a package from another repository)."
            } else {
                # OSV knows the package and lists no record for this version: not vulnerable.
                continue
            }
        }
        if ($null -ne $explanation) {
            foreach ($item in $key.Packages) {
                $findings.Add((New-HeadStartFinding -Package $item -Status 'NotAssessed' -Explanation $explanation))
            }
            continue
        }

        # Vulnerable: one entry per CVE with all its records and the highest fixed version, and
        # one entry per record without a CVE, in the order OSV lists the records.
        $entries = [System.Collections.Generic.List[hashtable]]::new()
        $entryOfCve = [System.Collections.Generic.Dictionary[string, hashtable]]::new([StringComparer]::Ordinal)
        foreach ($id in $answer.VulnIds) {
            $record = $null
            if (-not $records.TryGetValue($id, [ref]$record) -or $record.Status -eq 'Failed') {
                # OSV says the record affects the version, but its details are missing.
                $entries.Add(@{ Cve = $null; OsvIds = [System.Collections.Generic.List[string]]@($id); FixedVersion = $null })
                continue
            }
            $read = ConvertFrom-HeadStartOsvRecord -Record $record.Record -Ecosystem $key.Ecosystem -Name $key.Name -Version $key.Version
            if ($read.Cves.Count -eq 0) {
                $entries.Add(@{ Cve = $null; OsvIds = [System.Collections.Generic.List[string]]@($id); FixedVersion = $read.FixedVersion })
                continue
            }
            foreach ($cve in $read.Cves) {
                $entry = $null
                if (-not $entryOfCve.TryGetValue($cve, [ref]$entry)) {
                    $entry = @{ Cve = $cve; OsvIds = [System.Collections.Generic.List[string]]::new(); FixedVersion = $null }
                    $entryOfCve[$cve] = $entry
                    $entries.Add($entry)
                }
                $entry.OsvIds.Add($id)
                # The highest fixed version closes the CVE for every record that names a fix.
                if ($null -ne $read.FixedVersion -and ($null -eq $entry.FixedVersion -or
                        (Compare-HeadStartDebianVersion -ReferenceVersion $read.FixedVersion -DifferenceVersion $entry.FixedVersion) -gt 0)) {
                    $entry.FixedVersion = $read.FixedVersion
                }
            }
        }

        foreach ($item in $key.Packages) {
            foreach ($entry in $entries) {
                $parameters = @{ Package = $item; Status = 'Vulnerable'; OsvIds = $entry.OsvIds.ToArray() }
                if ($null -ne $entry.Cve) {
                    $parameters.Cve = $entry.Cve
                }
                if ($null -ne $entry.FixedVersion) {
                    $parameters.FixedVersion = $entry.FixedVersion
                }
                $findings.Add((New-HeadStartFinding @parameters))
            }
        }
    }

    # The state of OSV, from the answers that were used.
    if ($used.Count -eq 0) {
        $source = New-HeadStartSource -Name 'OSV' -Status 'Unavailable' -Reason "No package version could be looked up in OSV: $firstReason"
    } else {
        $oldest = $used[0].RetrievedAt
        $isStale = $false
        foreach ($item in $used) {
            if ($item.RetrievedAt -lt $oldest) {
                $oldest = $item.RetrievedAt
            }
            if ($item.Status -eq 'Stale') {
                $isStale = $true
            }
        }
        if ($isStale) {
            $source = New-HeadStartSource -Name 'OSV' -Status 'Stale' -RetrievedAt $oldest -Reason 'OSV could not be reached for some requests, so older saved answers were used.'
        } else {
            $source = New-HeadStartSource -Name 'OSV' -Status 'Fresh' -RetrievedAt $oldest
        }
    }

    Write-Verbose "OSV matching: $($findings.Count) finding(s) for $($keys.Count) package version(s)."
    @{ Findings = $findings; Source = $source }
}
