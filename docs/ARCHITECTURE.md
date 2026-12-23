# Architecture

The files and folders in this repository and what each one is for.

```
HeadStart/
├─ src/HeadStart/
│  ├─ HeadStart.psd1               module manifest: version, requirements, exported functions
│  ├─ HeadStart.psm1               loads the files in Private/ and Public/, exports only Public/
│  ├─ Public/
│  │  └─ Invoke-HeadStart.ps1     the one command for users: a complete run, from the host list to the reports
│  └─ Private/
│     ├─ Compare-HeadStartDebianVersion.ps1  compares two Debian version numbers by the rules of Debian Policy: -1, 0 or 1
│     ├─ ConvertFrom-HeadStartDpkgOutput.ps1  reads the dpkg-query package list into one hashtable per installed package
│     ├─ ConvertFrom-HeadStartNvdCve.ps1  picks one CVSS score from one CVE of an NVD answer
│     ├─ ConvertFrom-HeadStartOsRelease.ps1  reads the lines of an os-release file into a hashtable
│     ├─ ConvertFrom-HeadStartOsvRecord.ps1  reads the CVEs and the fixed version for one installed package version from an OSV record
│     ├─ ConvertFrom-HeadStartServiceOutput.ps1  reads the list of running services into the names of the packages that run them
│     ├─ ConvertTo-HeadStartFindingRow.ps1  turns a finding into one row of text fields
│     ├─ ConvertTo-HeadStartHtmlActionList.ps1  writes the action list of a run as a piece of HTML
│     ├─ ConvertTo-HeadStartHtmlFindingList.ps1  writes the findings of a run as one HTML table
│     ├─ ConvertTo-HeadStartHtmlSummary.ps1  writes the summary of a run as a piece of HTML, in plain language
│     ├─ Export-HeadStartCsvReport.ps1  writes the findings of a run to a CSV file
│     ├─ Export-HeadStartHtmlReport.ps1  writes the HTML report of a run: summary, action list and findings
│     ├─ Get-HeadStartActionList.ps1  groups the findings of all hosts into one ranked list of actions
│     ├─ Get-HeadStartDebianPackage.ps1  collects the packages of a Debian or Ubuntu host as HeadStart.Package objects, with Running
│     ├─ Get-HeadStartCacheEntry.ps1  reads one saved answer back and says whether it is still fresh
│     ├─ Get-HeadStartCacheFile.ps1  returns the path of the cache file for one request to a data source
│     ├─ Get-HeadStartEcosystem.ps1  turns the os-release fields into an OSV ecosystem name, or refuses the system
│     ├─ Get-HeadStartKevCatalog.ps1  downloads the CISA KEV catalog and gives the set of CVE IDs on it and the state of the catalog
│     ├─ Get-HeadStartKevFactor.ps1  the KEV factor of a finding: 1 on the CISA KEV catalog, 0 not on it, 0.5 unknown
│     ├─ Get-HeadStartOsvRecord.ps1  fetches the full OSV record of one vulnerability ID
│     ├─ Get-HeadStartOsvRecordSet.ps1  fetches the OSV record of many IDs, each once, several at the same time, with a progress bar
│     ├─ Get-HeadStartNvdAccess.ps1  reads the NVD API key from the secret vault and returns it with the gap between NVD requests
│     ├─ Get-HeadStartNvdCvss.ps1  asks the NVD for the CVSS score of each CVE, in batches, with a progress bar, and gives the state of the NVD
│     ├─ Get-HeadStartRanking.ps1  puts the scored findings in order of priority, the highest score first
│     ├─ Get-HeadStartScore.ps1  the score of a finding, 0 to 100: the weighted average of its factors
│     ├─ Get-HeadStartScoreExplanation.ps1  the plain-language text that says why a finding has its score
│     ├─ Get-HeadStartSecret.ps1  reads one secret from a vault, without ever asking a question
│     ├─ Get-HeadStartSeverityFactor.ps1  the severity factor of a finding: its CVSS score / 10, or the assumed CVSS / 10 without a score
│     ├─ Get-HeadStartRetryDelay.ps1  the seconds to wait before the next attempt of an HTTP request, from Retry-After or a doubling delay
│     ├─ Get-HeadStartUsageFactor.ps1  the usage factor of a finding: 1 when its package runs a service, 0 when not, 0.5 unknown
│     ├─ Group-HeadStartPackageVersion.ps1  groups packages into unique, sorted lookup keys: ecosystem, source package and source version
│     ├─ Import-HeadStartConfig.ps1  reads and checks the settings into a HeadStart.Config object
│     ├─ Import-HeadStartHostList.ps1  reads and checks the CSV host list into HeadStart.Host objects
│     ├─ Initialize-HeadStartFolder.ps1  creates a folder and checks that files can be written in it
│     ├─ Invoke-HeadStartApiRequest.ps1  sends one request to a data source through the cache, with a stale answer as fallback
│     ├─ Invoke-HeadStartCollection.ps1  collects every Ready host, several at the same time, with a progress bar
│     ├─ Invoke-HeadStartEnrichment.ps1  adds the CVSS score, the KEV status, the score and the explanation to the findings
│     ├─ Invoke-HeadStartHostCollection.ps1  runs the collector for the operating system of one host; a failure gives a CollectFailed host
│     ├─ Invoke-HeadStartHostNameLookup.ps1  starts a host name lookup and returns its task
│     ├─ Invoke-HeadStartHttpRequest.ps1  sends one HTTPS request with a time limit and retries, and returns the body
│     ├─ Invoke-HeadStartOsvMatching.ps1  turns the collected packages into findings with OSV, and gives the state of OSV
│     ├─ Invoke-HeadStartOsvQueryBatch.ps1  asks OSV which vulnerabilities affect each lookup key, in batches, following every page
│     ├─ Invoke-HeadStartProcess.ps1  runs a program with a time limit and returns its output, error lines and exit code
│     ├─ Invoke-HeadStartSsh.ps1   runs one fixed, read-only command on a host over ssh, with a time limit, and classifies failures
│     ├─ New-HeadStartAction.ps1   creates a HeadStart.Action object
│     ├─ New-HeadStartFinding.ps1  creates a HeadStart.Finding object
│     ├─ New-HeadStartHost.ps1     creates a HeadStart.Host object
│     ├─ New-HeadStartPackage.ps1  creates a HeadStart.Package object
│     ├─ New-HeadStartRunResult.ps1  creates a HeadStart.RunResult object
│     ├─ New-HeadStartSource.ps1   creates a HeadStart.Source object
│     ├─ Receive-HeadStartOutput.ps1  writes the warnings and errors of a step to the log and passes everything on
│     ├─ Save-HeadStartCacheEntry.ps1  saves one answer of a data source in its cache file
│     ├─ Save-HeadStartReport.ps1  writes the text of one report to its file
│     ├─ Resolve-HeadStartHostName.ps1  looks up the IP addresses of a host, with a time limit
│     ├─ Test-HeadStartAddress.ps1 checks that an address is an IPv4 address, IPv6 address or host name
│     ├─ Test-HeadStartHost.ps1    checks a host step by step and returns it with a status, a reason and its ecosystem
│     ├─ Wait-HeadStartRateLimit.ps1  waits until the next request to a data source keeps the minimum gap after the last one
│     └─ Write-HeadStartLog.ps1    writes one line to the log file of a run
├─ tests/
│  ├─ Unit/
│  │  ├─ HeadStart.Module.Tests.ps1   Pester tests for the manifest, import and exports
│  │  ├─ Public/
│  │  │  └─ Invoke-HeadStart.Tests.ps1  Pester tests for Invoke-HeadStart, with the steps that use the network mocked
│  │  └─ Private/
│  │     ├─ Compare-HeadStartDebianVersion.Tests.ps1  Pester tests for Compare-HeadStartDebianVersion, with results checked with dpkg
│  │     ├─ ConvertFrom-HeadStartDpkgOutput.Tests.ps1  Pester tests for ConvertFrom-HeadStartDpkgOutput
│  │     ├─ ConvertFrom-HeadStartNvdCve.Tests.ps1  Pester tests for ConvertFrom-HeadStartNvdCve
│  │     ├─ ConvertFrom-HeadStartOsRelease.Tests.ps1  Pester tests for ConvertFrom-HeadStartOsRelease
│  │     ├─ ConvertFrom-HeadStartOsvRecord.Tests.ps1  Pester tests for ConvertFrom-HeadStartOsvRecord
│  │     ├─ ConvertFrom-HeadStartServiceOutput.Tests.ps1  Pester tests for ConvertFrom-HeadStartServiceOutput
│  │     ├─ ConvertTo-HeadStartFindingRow.Tests.ps1  Pester tests for ConvertTo-HeadStartFindingRow
│  │     ├─ ConvertTo-HeadStartHtmlActionList.Tests.ps1  Pester tests for ConvertTo-HeadStartHtmlActionList
│  │     ├─ ConvertTo-HeadStartHtmlFindingList.Tests.ps1  Pester tests for ConvertTo-HeadStartHtmlFindingList
│  │     ├─ ConvertTo-HeadStartHtmlSummary.Tests.ps1  Pester tests for ConvertTo-HeadStartHtmlSummary
│  │     ├─ Export-HeadStartCsvReport.Tests.ps1  Pester tests for Export-HeadStartCsvReport
│  │     ├─ Export-HeadStartHtmlReport.Tests.ps1  Pester tests for Export-HeadStartHtmlReport
│  │     ├─ Get-HeadStartActionList.Tests.ps1  Pester tests for Get-HeadStartActionList
│  │     ├─ Get-HeadStartDebianPackage.Tests.ps1  Pester tests for Get-HeadStartDebianPackage
│  │     ├─ Get-HeadStartCacheEntry.Tests.ps1  Pester tests for Get-HeadStartCacheEntry
│  │     ├─ Get-HeadStartCacheFile.Tests.ps1  Pester tests for Get-HeadStartCacheFile
│  │     ├─ Get-HeadStartEcosystem.Tests.ps1  Pester tests for Get-HeadStartEcosystem
│  │     ├─ Get-HeadStartKevCatalog.Tests.ps1  Pester tests for Get-HeadStartKevCatalog
│  │     ├─ Get-HeadStartKevFactor.Tests.ps1  Pester tests for Get-HeadStartKevFactor
│  │     ├─ Get-HeadStartNvdAccess.Tests.ps1  Pester tests for Get-HeadStartNvdAccess
│  │     ├─ Get-HeadStartNvdCvss.Tests.ps1  Pester tests for Get-HeadStartNvdCvss
│  │     ├─ Get-HeadStartOsvRecord.Tests.ps1  Pester tests for Get-HeadStartOsvRecord
│  │     ├─ Get-HeadStartOsvRecordSet.Tests.ps1  Pester tests for Get-HeadStartOsvRecordSet
│  │     ├─ Get-HeadStartRetryDelay.Tests.ps1  Pester tests for Get-HeadStartRetryDelay
│  │     ├─ Get-HeadStartRanking.Tests.ps1  Pester tests for Get-HeadStartRanking
│  │     ├─ Get-HeadStartScore.Tests.ps1  Pester tests for Get-HeadStartScore
│  │     ├─ Get-HeadStartScoreExplanation.Tests.ps1  Pester tests for Get-HeadStartScoreExplanation
│  │     ├─ Get-HeadStartSecret.Tests.ps1  Pester tests for Get-HeadStartSecret, with a stand-in vault module
│  │     ├─ Get-HeadStartSeverityFactor.Tests.ps1  Pester tests for Get-HeadStartSeverityFactor
│  │     ├─ Get-HeadStartUsageFactor.Tests.ps1  Pester tests for Get-HeadStartUsageFactor
│  │     ├─ Group-HeadStartPackageVersion.Tests.ps1  Pester tests for Group-HeadStartPackageVersion
│  │     ├─ Import-HeadStartConfig.Tests.ps1 Pester tests for Import-HeadStartConfig
│  │     ├─ Import-HeadStartHostList.Tests.ps1  Pester tests for Import-HeadStartHostList
│  │     ├─ Initialize-HeadStartFolder.Tests.ps1  Pester tests for Initialize-HeadStartFolder
│  │     ├─ Invoke-HeadStartApiRequest.Tests.ps1  Pester tests for Invoke-HeadStartApiRequest
│  │     ├─ Invoke-HeadStartCollection.Tests.ps1  Pester tests for Invoke-HeadStartCollection
│  │     ├─ Invoke-HeadStartEnrichment.Tests.ps1  Pester tests for Invoke-HeadStartEnrichment
│  │     ├─ Invoke-HeadStartHostCollection.Tests.ps1  Pester tests for Invoke-HeadStartHostCollection
│  │     ├─ Invoke-HeadStartHostNameLookup.Tests.ps1  Pester tests for Invoke-HeadStartHostNameLookup
│  │     ├─ Invoke-HeadStartHttpRequest.Tests.ps1  Pester tests for Invoke-HeadStartHttpRequest
│  │     ├─ Invoke-HeadStartOsvMatching.Tests.ps1  Pester tests for Invoke-HeadStartOsvMatching
│  │     ├─ Invoke-HeadStartOsvQueryBatch.Tests.ps1  Pester tests for Invoke-HeadStartOsvQueryBatch
│  │     ├─ Invoke-HeadStartProcess.Tests.ps1  Pester tests for Invoke-HeadStartProcess
│  │     ├─ Invoke-HeadStartSsh.Tests.ps1    Pester tests for Invoke-HeadStartSsh
│  │     ├─ New-HeadStartAction.Tests.ps1    Pester tests for New-HeadStartAction
│  │     ├─ New-HeadStartFinding.Tests.ps1   Pester tests for New-HeadStartFinding
│  │     ├─ New-HeadStartHost.Tests.ps1      Pester tests for New-HeadStartHost
│  │     ├─ New-HeadStartPackage.Tests.ps1   Pester tests for New-HeadStartPackage
│  │     ├─ New-HeadStartRunResult.Tests.ps1 Pester tests for New-HeadStartRunResult
│  │     ├─ New-HeadStartSource.Tests.ps1    Pester tests for New-HeadStartSource
│  │     ├─ Receive-HeadStartOutput.Tests.ps1  Pester tests for Receive-HeadStartOutput
│  │     ├─ Resolve-HeadStartHostName.Tests.ps1  Pester tests for Resolve-HeadStartHostName
│  │     ├─ Save-HeadStartCacheEntry.Tests.ps1  Pester tests for Save-HeadStartCacheEntry
│  │     ├─ Save-HeadStartReport.Tests.ps1  Pester tests for Save-HeadStartReport
│  │     ├─ Test-HeadStartAddress.Tests.ps1  Pester tests for Test-HeadStartAddress
│  │     ├─ Test-HeadStartHost.Tests.ps1     Pester tests for Test-HeadStartHost
│  │     ├─ Wait-HeadStartRateLimit.Tests.ps1  Pester tests for Wait-HeadStartRateLimit
│  │     └─ Write-HeadStartLog.Tests.ps1     Pester tests for Write-HeadStartLog
│  ├─ Integration/
│  │  ├─ Invoke-HeadStart.Integration.Tests.ps1  one complete run against the hosts in docker/, with nothing mocked
│  │  └─ ExpectedVulnerabilities.psd1  the CVEs a scan of docker/debian12-old must find, and one it must not find
│  └─ Fixtures/
│     ├─ dpkg/
│     │  ├─ debian-12.txt          saved dpkg-query package list of Debian 12
│     │  ├─ debian-12-multiarch-removed.txt  Debian 12 with a package for a second architecture and a removed package
│     │  └─ ubuntu-24.04.txt       saved dpkg-query package list of Ubuntu 24.04
│     ├─ html/
│     │  └─ example-report.html    the expected HTML report of the fixed run result in Export-HeadStartHtmlReport.Tests.ps1
│     ├─ osv/
│     │  ├─ querybatch.json        saved OSV querybatch answer for three package versions: one with vulnerabilities, two without
│     │  ├─ querybatch-page-1.json  saved first page of a large OSV result, with a next_page_token
│     │  ├─ querybatch-page-last.json  saved last page of the same result, without a token
│     │  ├─ querybatch-without-version.json  saved OSV answer without versions: a package with records, one without, and an unknown name
│     │  ├─ vuln-DEBIAN-CVE-2010-4756.json  saved full OSV record of one vulnerability, without a fix
│     │  ├─ vuln-DLA-4213-1.json  saved OSV record of a Debian advisory without a CVE
│     │  ├─ vuln-DLA-4975-1.json  saved OSV record of a Debian advisory with four CVEs and a fixed version
│     │  ├─ vuln-UBUNTU-CVE-2016-2781.json  saved OSV record of an Ubuntu CVE without a fix
│     │  └─ vuln-USN-9444-1.json  saved OSV record of an Ubuntu advisory with a fixed version per Ubuntu release
│     ├─ kev/
│     │  └─ known_exploited_vulnerabilities.json  the CISA KEV catalog shortened to three of its entries; the header, with its count, is unchanged
│     ├─ nvd/
│     │  └─ cves.json              saved NVD CVE API answer for eight CVE IDs: every kind of CVSS score, one CVE without a score and one ID the NVD does not know
│     ├─ os-release/
│     │  ├─ *.os-release           saved os-release of Debian 11, 12, 13 and testing, Ubuntu 22.04 and 24.04, Kali rolling and Rocky Linux 9
│     │  └─ Ecosystems.psd1        the OSV ecosystem name of each saved Debian and Ubuntu release with a version number
│     ├─ services/
│     │  ├─ debian-12-systemd.txt  saved list of running services and their packages of Debian 12 with systemd
│     │  └─ no-systemd.txt         saved service list of a host without systemd
│     └─ ssh/
│        └─ SshResults.psd1        saved ssh results (output, error lines, exit code) for success and each failure
├─ config/
│  └─ HeadStart.Config.psd1        the settings with their default values; never secrets
├─ docker/
│  ├─ compose.yaml                 starts the three test hosts, on 127.0.0.1 only, with the public key that may log in
│  ├─ debian13/Dockerfile          Debian 13 with systemd, for the running services
│  ├─ ubuntu2404/Dockerfile        Ubuntu 24.04 without systemd
│  └─ debian12-old/Dockerfile      Debian 12.0 from 2023, with known vulnerabilities
├─ docs/
│  ├─ ANALYSIS.md                  measurements on real package data
│  ├─ ARCHITECTURE.md              this document
│  ├─ DESIGN.md                    design choices: alternatives, choice, why
│  ├─ REFERENCES.md                every source used, and where
│  └─ images/sample-report.png     picture of the HTML report for the README, from a scan of the test hosts
├─ build.ps1                       quality checks: Analyze, Test, Test-Integration, All
├─ PSScriptAnalyzerSettings.psd1   static-analysis rules for all PowerShell files
├─ .gitattributes                  LF line endings for every text file
├─ .gitignore                      keeps reports/, logs/, cache/, *.local.* and test output out of Git
├─ README.md                       what HeadStart is, installation, links
├─ CHANGELOG.md                    work log per day
├─ LICENSE                         MIT
├─ CODE_OF_CONDUCT.md              Contributor Covenant 2.1
└─ SECURITY.md                     reporting a vulnerability, security rules
```

## A run

`Invoke-HeadStart` is the only exported function. It connects the parts below; each step gets the output of the step before it.

| Step | Function | Gives |
| --- | --- | --- |
| 1. Settings, folders and host list | `Import-HeadStartConfig`, `Initialize-HeadStartFolder` (log and report folder), `Import-HeadStartHostList` | `HeadStart.Config` and the hosts |
| 2. Check the hosts, one by one, with a progress bar | `Test-HeadStartHost` | the hosts with a status |
| 3. Collect the packages of the `Ready` hosts | `Invoke-HeadStartCollection` | the hosts and their `HeadStart.Package` objects |
| 4. Find the known vulnerabilities | `Invoke-HeadStartOsvMatching` | `HeadStart.Finding` objects and the state of OSV |
| 5. Add the CVSS score, the KEV status and the score | `Invoke-HeadStartEnrichment` | scored findings and the state of the NVD and KEV |
| 6. Rank and group | `Get-HeadStartRanking`, `Get-HeadStartActionList` | the findings in order and the `HeadStart.Action` objects |
| 7. Write the reports | `New-HeadStartRunResult`, `Export-HeadStartHtmlReport`, `Export-HeadStartCsvReport` | the `HeadStart.RunResult` and two files |

A problem in step 1 stops the run before the first host is contacted. After that, only an error that is not about one host or one data source, such as a missing ssh program, stops it. The warnings and errors of steps 1 to 5 and 7 go through `Receive-HeadStartOutput`, which writes them to the log and still shows them. The status of each host and the paths of the reports and the log go to the information stream. With `-PassThru` the run result is returned too.

## Host check

`Test-HeadStartHost` takes a `HeadStart.Host` and runs four steps; the first step that fails sets the status and the reason, and the later steps are skipped.

| Step | Function | Status on failure |
| --- | --- | --- |
| 1. Look up the host name | `Resolve-HeadStartHostName` → `Invoke-HeadStartHostNameLookup` | `NameNotResolved` |
| 2. Test the SSH port with a TCP connection | `Test-Connection` | `PortUnreachable` |
| 3. Log in with a key and read os-release | `Invoke-HeadStartSsh -Command OsRelease` → `Invoke-HeadStartProcess` | `NameNotResolved`, `PortUnreachable`, `LoginFailed` or `NotSupported`, from the ssh error; `LoginFailed` when ssh does not finish in time |
| 4. Find the ecosystem | `ConvertFrom-HeadStartOsRelease` → `Get-HeadStartEcosystem` | `NotSupported` |

When every step succeeds, the host is returned with status `Ready` and `Os`, `OsVersion` and `Ecosystem` filled in. The result is always a new `HeadStart.Host` made by `New-HeadStartHost`; the input is not changed. Each step waits at most `ConnectTimeoutSeconds` for its connection, and the ssh step takes at most `CommandTimeoutSeconds` in total.

## Package collection

`Invoke-HeadStartCollection` takes every host of the run and collects the `Ready` ones: one after the other when `MaxParallelHosts` is 1, otherwise up to `MaxParallelHosts` at the same time with `ForEach-Object -Parallel`, each in its own runspace. A progress bar shows how many `Ready` hosts are collected. It returns `@{ Hosts = ...; Packages = ... }`: every host in the order of the input (a host whose collection failed replaced by its `CollectFailed` host) and the packages of all hosts in host order.

For each `Ready` host, `Invoke-HeadStartHostCollection` picks the collector for its `Os` from a table (`debian` and `ubuntu`: `Get-HeadStartDebianPackage`) and returns `@{ Host = ...; Packages = ... }`:

| Outcome | `Host` | `Packages` |
| --- | --- | --- |
| The collector succeeds | the input host itself | the packages, in a list |
| The collector writes `HeadStartCollectFailed`, or there is no collector for the `Os` | a new host with status `CollectFailed` and the reason, same address, port, user and operating system | an empty list |

### Debian and Ubuntu

`Get-HeadStartDebianPackage` takes a `Ready` host and returns its `HeadStart.Package` objects.

| Step | Function | On failure |
| --- | --- | --- |
| 1. Read the package list | `Invoke-HeadStartSsh -Command DpkgPackages` → `ConvertFrom-HeadStartDpkgOutput` | error `HeadStartCollectFailed` with the reason, no packages |
| 2. Read the running services | `Invoke-HeadStartSsh -Command RunningServices` → `ConvertFrom-HeadStartServiceOutput` | a warning; every package gets `Running` `Unknown` |
| 3. Create the packages | `New-HeadStartPackage` | |

`Running` is `Yes` for a package that owns the program of a running service, `No` for the other packages when systemd answered, and `Unknown` when the services are not known.

## Lookup keys

`Group-HeadStartPackageVersion` takes the collected packages and returns one `List` of hashtables, one per unique combination of OSV ecosystem (from the package's host), source package name and source version:

| Key | Content |
| --- | --- |
| `Ecosystem` | OSV ecosystem of the hosts (`Debian:12`) |
| `Name` | source package name (`openssl`) |
| `Version` | source package version |
| `Packages` | every `HeadStart.Package` with this ecosystem, source name and source version, in input order (references) |

The keys are sorted by ecosystem, name and version in ordinal order. A package whose host has no ecosystem is refused.

## Asking OSV

`Invoke-HeadStartOsvQueryBatch` sends the lookup keys to `<OsvApiUrl>/v1/querybatch`, at most `OsvBatchSize` per request, through `Invoke-HeadStartApiRequest` (source `OSV`, no gap between requests). When a result has a `next_page_token`, it asks again for those keys only, with the token, until no token is left. It returns one `List` of hashtables, one per key in input order:

| Field | Content |
| --- | --- |
| `Key` | the lookup key (a reference) |
| `Status` | `Fresh`, `Stale` (an older saved answer was used for at least one page) or `Failed` (no usable answer) |
| `RetrievedAt` | when the oldest answer used for the key arrived (UTC); `$null` without an answer |
| `VulnIds` | the IDs of the vulnerabilities OSV lists for the key, each once; empty when it lists none |
| `Reason` | why the key is `Failed`; `$null` otherwise |

| Situation | Result |
| --- | --- |
| OSV answers | `Fresh` or `Stale`, with the IDs of every page |
| The request fails (after the retries, and without a saved answer) | every key of that request `Failed`, one warning |
| The answer is not one result per query in the documented form | every key of that request `Failed`, one warning |
| The result of one key is not in the documented form, holds an invalid ID or repeats the token of the page before | that key `Failed` (IDs already found are kept), one warning |

With `-WithoutVersion`, each query holds only ecosystem and name, so OSV lists every record it has for the package, whatever the version. An empty `VulnIds` then means OSV has no record of the package in that ecosystem. One ID is enough to know that, so a next page is only asked for while a key has no ID yet; `VulnIds` holds the records found so far, not the vulnerabilities of the version.

`Get-HeadStartOsvRecord` fetches the full record of one ID from `<OsvApiUrl>/v1/vulns/<ID>`, through `Invoke-HeadStartApiRequest` (source `OSV`, no gap). It returns one hashtable:

| Field | Content |
| --- | --- |
| `Id` | the ID that was asked for |
| `Status` | `Fresh`, `Stale` (an older saved answer was used) or `Failed` (no usable record) |
| `RetrievedAt` | when the answer arrived (UTC); `$null` without an answer |
| `Record` | the record as a hashtable, read from the JSON of the answer; `$null` when `Failed` |
| `Reason` | why the record is `Failed`; `$null` otherwise |

A record is only used when it is a JSON object whose `id` is exactly the ID asked for. A failure writes no warning; it is in `Status` and `Reason`.

`Get-HeadStartOsvRecordSet` runs `Get-HeadStartOsvRecord` once for every different ID (compared exactly, letter case included) and returns one `Dictionary` from each ID to its result. With `OsvMaxParallelRequests` 1 it fetches one record at a time in the current runspace; with more, that many workers in their own runspaces (`ForEach-Object -Parallel`) take IDs from one shared queue until it is empty. The progress bar counts the records fetched.

| Situation | Result |
| --- | --- |
| Records fail | they stay `Failed` with their reason; one warning with the number, the first ID and its reason |
| Records come from older saved answers | they stay `Stale`; one warning with the number and the time of the oldest |
| A request writes a warning | not passed on; the two warnings above count the records instead |
| A request writes an error | the first error of each kind is passed on; one warning counts the others |
| An exception that is not about one record | the run stops |

`ConvertFrom-HeadStartOsvRecord` reads one record for one installed package version that OSV matched with it, in a Debian or Ubuntu ecosystem. It returns one hashtable:

| Field | Content |
| --- | --- |
| `Id` | the ID of the record |
| `Cves` | the CVE IDs from the record ID, `aliases` and `upstream`, in the order of the record and each once (a `string[]`, empty when the record has no CVE) |
| `FixedVersion` | the lowest `fixed` version above the installed one, from the `ECOSYSTEM` ranges of the entries for exactly this ecosystem and package name; `$null` when no fix is known |

Parts of the record that are not in the OSV format, and fixed versions that are not Debian version numbers, are skipped. The function writes no error or warning.

## Matching

`Invoke-HeadStartOsvMatching` takes the collected packages and returns one hashtable with `Findings` (a `List` of `HeadStart.Finding`) and `Source` (the `HeadStart.Source` of OSV). It groups the packages into lookup keys, asks OSV about every key, asks again without the version for the keys without a record, fetches every record once and reads it. Every package of a key gets the findings of that key, in the order of the keys.

| Answer of OSV for the version | Answer without the version | Result for each package of the version |
| --- | --- | --- |
| Records | | one `Vulnerable` finding per CVE, with every record that names it and the highest fixed version any of them names; one `Vulnerable` finding without a CVE per record that names none or could not be fetched |
| No record | records | not vulnerable: no finding |
| No record | no record | `NotAssessed`: OSV has no record of the package (never reported, or not tracked by OSV) |
| No record | failed | `NotAssessed` with the reason |
| Failed | | `NotAssessed` with the reason |

`Source` is `Unavailable` when no version got an answer, `Stale` when an older saved answer was used for any request, and `Fresh` otherwise; `RetrievedAt` is the time of the oldest answer used. Without packages, OSV is not asked and `Source` is `$null`.

## CVSS scores from the NVD

`ConvertFrom-HeadStartNvdCve` reads one `cve` object of an NVD CVE API answer and returns one hashtable:

| Field | Content |
| --- | --- |
| `Id` | the CVE ID |
| `Cvss` | the chosen CVSS base score (a `double`); `$null` when the CVE has no valid score |
| `CvssVersion` | `3.1`, `3.0`, `4.0` or `2.0`; `$null` without a score |
| `CvssSource` | `Primary` or `Secondary`: the type of source of the chosen score; `$null` without a score |
| `PrimaryCvss` | when the chosen score is `Secondary`: the highest `Primary` score of the first older version that has one; `$null` otherwise |
| `PrimaryCvssVersion` | the version of `PrimaryCvss`; `$null` without it |

The version decides first (3.1, then 3.0, then 4.0, then 2.0); within a version a `Primary` score comes before a `Secondary` one, and of several scores of the same type the highest is taken. Entries that are not in the documented form are skipped; the function writes no error or warning.

`Get-HeadStartNvdCvss` takes CVE IDs and asks `<NvdApiUrl>/rest/json/cves/2.0?cveIds=…` about each ID once, sorted in ordinal order, at most `NvdBatchSize` IDs per request, through `Invoke-HeadStartApiRequest` (source `NVD`, with the gap from `Get-HeadStartNvdAccess` and the API key in the `apiKey` header when there is one). It reads each answer with `ConvertFrom-HeadStartNvdCve` and returns one hashtable with `Scores` and `Source`. A progress bar shows how many CVEs are looked up.

`Scores` is a `Dictionary` from each CVE ID (compared exactly) to a hashtable with `Id`, `Status`, `RetrievedAt`, `Reason` and the score fields above:

| Situation | `Status` | Score fields | `Reason` |
| --- | --- | --- | --- |
| The NVD answered and scored the CVE | `Fresh` or `Stale` | the chosen score | `$null` |
| The NVD answered without a score, or does not know the CVE | `Fresh` or `Stale` | `$null` | `$null` |
| The request failed (after the retries, and without a saved answer), with one warning | `Failed` | `$null` | the error of the request |
| The answer, or any part of it, is not in the documented form, with one warning | `Failed` | `$null` | the answer could not be read |

`Source` is the `HeadStart.Source` of the NVD: `Unavailable` when no request got an answer, `Stale` when an older saved answer was used, and `Fresh` otherwise; `RetrievedAt` is the time of the oldest answer used. Without CVE IDs, the NVD is not asked and `Source` is `$null`.

## The CISA KEV catalog

`Get-HeadStartKevCatalog` downloads the catalog from `KevCatalogUrl` in one request through `Invoke-HeadStartApiRequest` (source `KEV`) and returns one hashtable with `CveIds` and `Source`:

| Situation | `CveIds` | `Source` |
| --- | --- | --- |
| The catalog was downloaded and read | a `HashSet` of the CVE IDs on it, compared exactly | `Fresh`, or `Stale` when an older saved copy was used |
| The download failed (after the retries, and without a saved copy), with one warning | `$null` | `Unavailable`, with the error of the request |
| The catalog is not in the documented form, or one entry has no valid `cveID`, with one warning | `$null` | `Unavailable`: the catalog could not be read |

`$null` means not known; it is never an empty set, which would mean that no CVE is on the catalog.

## Ranking factors

Each ranking factor is one function that takes `-Finding` (a `HeadStart.Finding` with status `Vulnerable`) and `-Config` (the `HeadStart.Config`) and returns a `double` from 0 to 1. A `NotAssessed` finding is refused: it is not scored.

| Factor | Function | Value |
| --- | --- | --- |
| Severity | `Get-HeadStartSeverityFactor` | `Cvss` / 10; without a CVSS score, `AssumedCvss` / 10 |
| KEV | `Get-HeadStartKevFactor` | `OnKev` Yes 1, No 0, Unknown 0.5; any other `OnKev` is refused |
| Usage | `Get-HeadStartUsageFactor` | `Running` of the package Yes 1, No 0, Unknown 0.5; any other `Running` is refused |

## Score and explanation

`Get-HeadStartScore` takes the same `-Finding` and `-Config`, calls every factor and returns the score, a `double` from 0 to 100 with one decimal:

`100 × (ScoreWeightSeverity × severity + ScoreWeightKev × KEV + ScoreWeightUsage × usage) / (sum of the three weights)`

`Get-HeadStartScoreExplanation` takes the finding, the settings, the score (`-Score`) and the result of `Get-HeadStartNvdCvss` for its CVE (`-NvdScore`, left out for a finding without a CVE) and returns one text:

| Part | Text |
| --- | --- |
| Score | "Score 79.0." |
| Severity, with a CVSS score | "CVSS 7.8 (v3.1)."; "CVSS 5.5 (v3.1, from a secondary source)."; "CVSS 4.6 (v3.1, from a secondary source; the primary source gives 6.5 in v3.0)." |
| Severity, without one | "Not scored: no CVSS score in the NVD, ranked as CVSS 7.0.", or with the reason "the NVD could not be reached" or "no CVE ID" |
| KEV | "On the CISA KEV catalog: actively exploited."; "Not on the CISA KEV catalog."; "KEV not checked (counts half)." |
| Usage | "Runs a service."; "Does not run a service."; "Not known whether the package runs a service (counts half)." |

Both return a value and leave the finding unchanged. A `NotAssessed` finding is refused.

## Enriching the findings

`Invoke-HeadStartEnrichment` takes the findings of `Invoke-HeadStartOsvMatching` and the settings, and returns one hashtable with `Findings` (a `List` of `HeadStart.Finding`, in the same order) and `Sources` (a `List` with the `HeadStart.Source` of the NVD and of KEV). It collects every CVE once, reads the API key with `Get-HeadStartNvdAccess`, asks `Get-HeadStartNvdCvss` and `Get-HeadStartKevCatalog`, and makes a new, scored finding for every `Vulnerable` one.

| Finding | Result |
| --- | --- |
| `Vulnerable`, with a CVE | a new finding with `Cvss` and `CvssVersion` (empty without a score), `OnKev` `Yes` or `No`, `Score` and `Explanation` |
| `Vulnerable`, with a CVE, KEV catalog not known | the same, with `OnKev` `Unknown` |
| `Vulnerable`, without a CVE | a new finding without a CVSS score, with `OnKev` `Unknown`, `Score` and `Explanation` |
| `NotAssessed` | the same finding, without a score |

When no finding has a CVE, the vault is not read, no source is asked and `Sources` is empty.

## Ranking the findings

`Get-HeadStartRanking` takes the scored findings and returns a `List` with the same objects, in order of priority:

1. the `Vulnerable` findings, highest `Score` first; with the same score by CVE ID (a finding without a CVE first), source package, host address and port;
2. the `NotAssessed` findings, in the order they were given.

A `Vulnerable` finding without a score is refused.

## The action list

`Get-HeadStartActionList` takes the scored findings and returns a `List` of `HeadStart.Action`. It puts the `Vulnerable` findings of all hosts in one group per ecosystem, source package and type:

| Findings of one source package in one ecosystem | Result |
| --- | --- |
| with a fixed version | one `Update` action; `TargetVersion` is the highest fixed version, compared with `Compare-HeadStartDebianVersion` |
| without a fixed version | one `NoPatch` action |
| `NotAssessed` | no action |

The highest `Score` comes first; with the same score, the action for the most hosts, then by source package, ecosystem and type (`Update` before `NoPatch`). A `Vulnerable` finding without a score, or on a host without an ecosystem, is refused.

## Finding rows

`ConvertTo-HeadStartFindingRow` turns a finding, its package and its host into one flat object. Every field is text, in this order:

| Fields | Content |
| --- | --- |
| `Score` | score of the finding with one decimal; empty when not ranked |
| `Status` | `Vulnerable` or `NotAssessed` |
| `Host`, `Port`, `Ecosystem` | address, SSH port and OSV ecosystem of the host |
| `Package`, `Version` | installed binary package and its version |
| `SourcePackage`, `SourceVersion` | source package it was built from and its version |
| `Cve`, `OsvIds` | CVE ID, and the OSV IDs separated by spaces |
| `FixedVersion` | fixed version of the source package; empty when no fix is known |
| `Cvss`, `CvssVersion` | CVSS score with one decimal and its version; empty when not scored |
| `OnKev`, `Running` | `Yes`, `No` or `Unknown`; `OnKev` is empty for `NotAssessed` |
| `Explanation` | why the finding has its score, or why the package was not assessed, on one line |

## Report files

`Save-HeadStartReport` writes the text of one report to `<ReportPath>/HeadStart-<run start as yyyyMMdd-HHmmss>.<csv or html>`, as UTF-8 without a byte order mark, and returns the file. When the file cannot be written, it writes an error (`HeadStartReportWriteFailed`) and returns nothing. Each format has its own `Export-` function that makes the text and calls it.

## CSV report

`Export-HeadStartCsvReport` makes the text of the CSV file from a `HeadStart.RunResult`: a header and one line per finding row, in the order of the run result. The delimiter is the setting `CsvDelimiter`, and every field is between double quotes. Without findings, the file holds only the header.

The file lists findings only: a host that could not be scanned is not in it.

## HTML summary

`ConvertTo-HeadStartHtmlSummary` turns a `HeadStart.RunResult` into one `<section id="summary">`, as text:

| Part | Content |
| --- | --- |
| two sentences | how many hosts were scanned; what was found and the first update to install |
| actively exploited and no patch yet | each such vulnerability with its source package and number of hosts, in the order of the findings; left out when there is none |
| key numbers | hosts scanned, hosts with a known vulnerability, known vulnerabilities, actively exploited, updates to install, without a known fix, without a severity score, packages that could not be checked |
| hosts not scanned | address, port, problem and reason of each host that is not `Ready` |
| age of the data | state, time, age and reason of each data source; the age is counted from the start of the run |

A vulnerability counts once, however many hosts have it: by its CVE, or by its OSV IDs when it has no CVE.

## HTML action list

`ConvertTo-HeadStartHtmlActionList` turns the `HeadStart.Action` objects into one `<section id="actions">`, as text, with two numbered lists in the order of the actions: the updates to install, and the source packages without a patch. Each action shows its source package and ecosystem (and the version to install), its most urgent vulnerability with the explanation of the score, the CVEs on the CISA KEV catalog and the installed packages. The hosts (`address:port`) and the vulnerabilities are folded away in `<details>` elements.

| Vulnerability without a fix | Text |
| --- | --- |
| with a CVE | "No patch yet for CVE-2010-4756, reduce the risk another way." |
| without a CVE | "No fix known for DLA-4213-1, reduce the risk another way." |

## HTML report

`Export-HeadStartHtmlReport` puts three sections in one page, each made by its own function from the `HeadStart.RunResult`:

```text
RunResult ──────────► ConvertTo-HeadStartHtmlSummary      <section id="summary">
RunResult.Actions ──► ConvertTo-HeadStartHtmlActionList   <section id="actions">
RunResult.Findings ─► ConvertTo-HeadStartHtmlFindingList  <section id="findings">
```

`ConvertTo-HeadStartHtmlFindingList` gives one table with a row per finding and the same fields as the CSV report. With more findings than the setting `HtmlMaxFindings`, the table holds only the most urgent ones and a sentence above it says so; the summary, the action list and the CSV report always cover every finding.

The page holds its own style and uses no script, font or image, so it opens offline. The same run result always gives exactly the same file.

## HTTP requests

`Invoke-HeadStartApiRequest` is the one entry point for a request to a data source:

| Situation | What happens | Result `Status` |
| --- | --- | --- |
| A fresh answer in the cache | no request, no wait | `Fresh`, `FromCache` true |
| No fresh answer | wait for the rate limit, send the request, save the answer | `Fresh`, `FromCache` false |
| The source cannot be reached (time-out, no connection, 429 or server errors after the last attempt) and an older answer is saved | warning with the error and the time of the saved answer | `Stale`, `FromCache` true |
| The source cannot be reached and nothing is saved, or the source refuses the request | the error of the request, no result | |

The result is a hashtable with `Content`, `Status`, `RetrievedAt` (UTC) and `FromCache`. The steps below it are the following functions.

`Invoke-HeadStartHttpRequest` sends one GET or POST request to an `https` address and returns the body as text. Each attempt takes at most `HttpTimeoutSeconds`; a failure that can pass is tried again, up to `HttpMaxAttempts` attempts, after the wait `Get-HeadStartRetryDelay` gives.

| Outcome | Tried again | Result |
| --- | --- | --- |
| Any 2xx status | | the body |
| HTTP 429 | yes | error `HeadStartHttpRateLimited` after the last attempt |
| HTTP 500, 502, 503, 504 | yes | error `HeadStartHttpServerError` after the last attempt |
| No answer within `HttpTimeoutSeconds` | yes | error `HeadStartHttpTimedOut` after the last attempt |
| No connection | yes | error `HeadStartHttpConnectFailed` after the last attempt |
| The source asks to wait longer than `HttpMaxRetryWaitSeconds` | no | the error of that answer at once |
| Any other status, or a redirect | no | error `HeadStartHttpRequestFailed` at once |

`Get-HeadStartNvdAccess` gives the NVD API key (a `SecureString` from `Get-HeadStartSecret`, or `$null`) and the gap between NVD requests that goes with it: `NvdApiKeyIntervalMilliseconds` with a key, `NvdIntervalMilliseconds` without one, with a warning. `Get-HeadStartSecret` runs `Get-Secret` in its own runspace without a host, so a locked vault gives an error instead of a question for its password.

`Wait-HeadStartRateLimit` keeps a minimum gap between two requests to the same data source. It remembers per source, in the module, the moment its last request could go, and waits for the rest of the gap when the next one comes too early.

`Get-HeadStartCacheFile` gives the file an answer of a data source is saved in: `<CachePath>/<Source>/<SHA-256 of method, address and body>.json`. `Save-HeadStartCacheEntry` writes it as JSON with two fields: `RetrievedAt` (ISO 8601, UTC) and `Content` (the answer as it arrived). `Get-HeadStartCacheEntry` reads it back as a hashtable with `Content`, `RetrievedAt`, `Age` and `IsFresh` (younger than `CacheMaxAgeHours`); an older answer is returned too, with `IsFresh` false. A missing file returns nothing; a damaged or unreadable file returns nothing with a warning.

## Standard objects

Components exchange `[PSCustomObject]` objects with a `PSTypeName`. Each object type is created by one function in `Private/`; it checks every field and returns the fields in a fixed order.

### HeadStart.Host

Created by `New-HeadStartHost`. `Import-HeadStartHostList` creates one per row of the host list, a CSV file with the columns `Address`, `User` and, optionally, `Port`.

| Field | Type | Content |
| --- | --- | --- |
| `Address` | string | IPv4 address, IPv6 address or host name, checked by `Test-HeadStartAddress` |
| `Port` | int | SSH port, 1 to 65535 |
| `User` | string | user name for the SSH login: 1 to 32 lowercase letters, digits, `_` or `-`, starting with a letter or `_` |
| `Status` | string | `NotChecked` (default), `Ready`, `NameNotResolved`, `PortUnreachable`, `LoginFailed`, `NotSupported` or `CollectFailed` |
| `Reason` | string | why the host has a failure status; `$null` for `NotChecked` and `Ready` |
| `Os` | string | `ID` from `/etc/os-release` (`debian`, `ubuntu`); `$null` when unknown |
| `OsVersion` | string | `VERSION_ID` from `/etc/os-release` (`12`, `22.04`); `$null` when unknown |
| `Ecosystem` | string | OSV ecosystem name (`Debian:12`, `Ubuntu:22.04:LTS`); `$null` when unknown |

### HeadStart.Package

Created by `New-HeadStartPackage`. One object per installed package per host.

| Field | Type | Content |
| --- | --- | --- |
| `Host` | HeadStart.Host | the host the package is installed on (a reference, not a copy) |
| `Name` | string | binary package name without architecture (`libssl3`) |
| `Version` | string | binary package version |
| `SourceName` | string | source package the binary was built from (`openssl`); the name vulnerability data uses |
| `SourceVersion` | string | source package version |
| `Running` | string | `Yes`, `No` or `Unknown` (default): whether the package provides a running service |

### HeadStart.Finding

Created by `New-HeadStartFinding`. One object per CVE per package, one per OSV record without a CVE, or one `NotAssessed` object for a package that could not be looked up. A field that is not known is `$null`, never 0.

| Field | Type | Content |
| --- | --- | --- |
| `Package` | HeadStart.Package | the package the finding is about (a reference, not a copy) |
| `Status` | string | `Vulnerable` or `NotAssessed` |
| `Cve` | string | CVE identifier (`CVE-2023-4911`); `$null` for `NotAssessed`, and for `Vulnerable` when the OSV record names no CVE or could not be fetched |
| `OsvIds` | string[] | OSV records that report the vulnerability (`DSA-5514-1`); required for `Vulnerable`, `$null` for `NotAssessed` |
| `FixedVersion` | string | first fixed package version; `$null` when unknown |
| `Cvss` | double | CVSS base score, 0.0 to 10.0; `$null` when not scored |
| `CvssVersion` | string | `2.0`, `3.0`, `3.1` or `4.0`; set together with `Cvss` |
| `OnKev` | string | `Yes`, `No` or `Unknown` (default for `Vulnerable`): whether the CVE is in the CISA KEV catalog |
| `Score` | double | priority score, 0 to 100; `$null` until ranked |
| `Explanation` | string | why the finding has its score, or why the package was not assessed; required with `Score` and for `NotAssessed` |

### HeadStart.Action

Created by `New-HeadStartAction` from a list of findings. One object per update of one source package in one ecosystem, across all hosts. Every field except `TargetVersion` is derived from the findings.

| Field | Type | Content |
| --- | --- | --- |
| `Score` | double | the highest score of the findings |
| `Type` | string | `Update` (install `TargetVersion`) or `NoPatch` (no fixed version known) |
| `Ecosystem` | string | OSV ecosystem of the hosts (`Debian:12`) |
| `SourceName` | string | source package to update (`glibc`) |
| `TargetVersion` | string | version to install, one of the findings' fixed versions; `$null` for `NoPatch` |
| `PackageNames` | string[] | installed binary packages from the source package (`libc6`, `libc-bin`), sorted |
| `Hosts` | List of HeadStart.Host | each affected host once, in order of first appearance (references) |
| `Cves` | string[] | each CVE once, sorted: closed by the update, or still open for `NoPatch` |
| `KevCves` | string[] | the CVEs in the CISA KEV catalog, sorted; empty when none is, `$null` when KEV was not checked for every CVE or no finding has a CVE |
| `OtherIds` | string[] | the OSV IDs of the findings without a CVE (`DLA-4213-1`), each once, sorted; empty when every finding has a CVE |
| `Findings` | HeadStart.Finding[] | the findings the action covers (references) |

### HeadStart.Source

Created by `New-HeadStartSource`. One object per data source per run.

| Field | Type | Content |
| --- | --- | --- |
| `Name` | string | data source (`OSV`, `NVD`, `KEV`) |
| `Status` | string | `Fresh` (fetched in the run or from an unexpired cache), `Stale` (expired cache used because the source was unreachable) or `Unavailable` (no data) |
| `RetrievedAt` | DateTimeOffset | when the oldest data used from the source was fetched; `$null` for `Unavailable` |
| `Reason` | string | why live data was not used; `$null` for `Fresh` |

### HeadStart.RunResult

Created by `New-HeadStartRunResult`. Everything one run produced. The factory checks that the objects belong together: every package's host is in `Hosts`, every finding's package is in `Packages` and every finding of an action is in `Findings`.

| Field | Type | Content |
| --- | --- | --- |
| `Start` | DateTimeOffset | when the run started |
| `End` | DateTimeOffset | when the run ended; not before `Start` |
| `HostsTotal` | int | number of hosts |
| `HostsScanned` | int | number of hosts with status `Ready` |
| `Hosts` | List of HeadStart.Host | every host, failed ones included; at least one, none `NotChecked`, each once |
| `Packages` | List of HeadStart.Package | every collected package; may be empty |
| `Findings` | List of HeadStart.Finding | every finding, `NotAssessed` included; may be empty |
| `Actions` | List of HeadStart.Action | the action list; may be empty |
| `Sources` | List of HeadStart.Source | the state of each data source, each name once; may be empty |

The lists hold references: `$result.Findings[0].Package` is the same object as the one in `Packages`, and its `Host` the same object as the one in `Hosts`.

### HeadStart.Config

Created by `Import-HeadStartConfig`. The settings for one run: the default of each setting, replaced by the value in the configuration file, replaced by an override.

| Field | Type | Content |
| --- | --- | --- |
| `DefaultPort` | int | SSH port for a host without its own port, 1 to 65535; default 22 |
| `SshConfigPath` | string | full path of the ssh configuration file that ssh uses instead of the user's own; must exist; default empty: the user's own ssh configuration |
| `LogPath` | string | folder for the log files, absolute or relative to the current location; default `logs` |
| `LogLevel` | string | lowest level written to the log: `Error`, `Warning`, `Info` (default) or `Verbose` |
| `ConnectTimeoutSeconds` | int | seconds to wait for a host name lookup, for the SSH port check and for an SSH connection, 1 to 60; default 5 |
| `CommandTimeoutSeconds` | int | seconds one command on a host may take in total, the SSH connection included, 5 to 600 and at least `ConnectTimeoutSeconds`; default 60 |
| `MaxParallelHosts` | int | number of hosts collected at the same time, 1 to 64; 1 collects them one after the other; default 10 |
| `HttpTimeoutSeconds` | int | seconds one attempt of an HTTP request may take, 1 to 300; default 30 |
| `HttpMaxAttempts` | int | attempts of an HTTP request in total, 1 to 10; default 4 |
| `HttpRetryDelaySeconds` | int | wait after the first failed attempt when the source does not say how long, doubled after every next attempt, 1 to 60; default 2 |
| `HttpMaxRetryWaitSeconds` | int | longest wait between two attempts, 1 to 3600; default 120 |
| `CachePath` | string | folder for the saved answers of the data sources, absolute or relative to the current location; default `cache` |
| `CacheMaxAgeHours` | int | hours a saved answer is used without asking the data source again, 1 to 720; default 24 |
| `NvdApiKeySecretName` | string | name of the SecretManagement secret that holds the NVD API key; default `HeadStart-NvdApiKey` |
| `NvdIntervalMilliseconds` | int | milliseconds between two NVD requests without an API key, 100 to 60000; default 6000 |
| `NvdApiKeyIntervalMilliseconds` | int | milliseconds between two NVD requests with an API key, 100 to 60000; default 600 |
| `NvdApiUrl` | string | address of the NVD API, absolute `https` without a query or fragment; default `https://services.nvd.nist.gov` |
| `NvdBatchSize` | int | most CVE IDs in one request to the NVD, 1 to 100; default 100 |
| `OsvApiUrl` | string | address of the OSV API, absolute `https` without a query or fragment; default `https://api.osv.dev` |
| `OsvBatchSize` | int | most package versions in one request to OSV, 1 to 1000; default 1000 |
| `OsvMaxParallelRequests` | int | number of OSV records fetched at the same time, 1 to 32; default 8 |
| `KevCatalogUrl` | string | address of the CISA KEV catalog as one JSON file, absolute `https` without a query or fragment; default `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| `AssumedCvss` | double | CVSS score used to rank a vulnerability without one, 0 to 10 (`7` and `7.0` are both accepted); default 7.0 |
| `ScoreWeightSeverity` | double | weight of the severity factor in the score, 0 to 100; default 0.5 |
| `ScoreWeightKev` | double | weight of the KEV factor in the score, 0 to 100; default 0.3 |
| `ScoreWeightUsage` | double | weight of the usage factor in the score, 0 to 100; default 0.2. At least one of the three weights must be more than 0 |
| `ReportPath` | string | folder for the reports, absolute or relative to the current location; default `reports` |
| `CsvDelimiter` | string | character between the fields of the CSV report: `,` (default) or `;` |
| `HtmlMaxFindings` | int | most rows in the table with all findings of the HTML report, 1 to 100000; default 10000 |
