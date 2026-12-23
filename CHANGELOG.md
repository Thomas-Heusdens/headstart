# Changelog

Work log: what was added, changed or improved each day.

## 2026-12-23

- Added `docker/`: three test hosts to scan (Debian 13 with systemd, Ubuntu 24.04 and an old Debian 12.0), started with Docker Compose.
- Added `tests/Integration/ExpectedVulnerabilities.psd1`: the CVEs a scan of the old test host must find, and one it must not find.
- Added the integration test: `./build.ps1 -Task Test-Integration` starts the test hosts, scans them with real data sources, checks the result and removes the hosts.
- Improved the README: installation for users, what each requirement is for, a sample report, the limits of the result, and the main sources.
- Corrected the README: the tested version of the OpenSSH client is 9.5p2.
- Checked all documentation against the code and every link. In `docs/REFERENCES.md`, merged R64 into R19 (the same page) and completed the lists of files.
- Corrected a quote in `docs/ANALYSIS.md`.
- Added a statement about the use of AI to the README.
- Fixed a run that waited forever when the vault with the NVD API key was locked: added `Get-HeadStartSecret`, which reads a secret without ever asking a question, with Pester tests.

## 2026-12-22

- Changed `ConvertTo-HeadStartHtmlSummary`: the summary names every actively exploited vulnerability without a known fix, with its package and the number of hosts.
- Corrected the README: the HTML report shows at most `HtmlMaxFindings` findings.
- Added the setting `SshConfigPath` (default empty): an ssh configuration file for the scan, used instead of the user's own.

## 2026-12-21

- Added the field `OtherIds` to `HeadStart.Action`: the OSV IDs of the findings without a CVE.
- Changed `New-HeadStartAction`: a finding without a CVE no longer sets `KevCves` to not checked, an error names its OSV ID, and the lists are sorted the same way on every computer.
- Added `Get-HeadStartActionList`: groups the findings of all hosts into one ranked list of actions, with the highest fixed version as target, with Pester tests.
- Added `ConvertTo-HeadStartFindingRow`: turns a finding into one row of text fields, with Pester tests.
- Added the settings `ReportPath` (default `reports`) and `CsvDelimiter` (default `,`).
- Added `Export-HeadStartCsvReport`: writes the findings of a run to a CSV file, with Pester tests.
- Added `ConvertTo-HeadStartHtmlSummary`: writes the summary of a run as a piece of HTML, in plain language, with Pester tests.
- Added `ConvertTo-HeadStartHtmlActionList`: writes the updates to install and the packages without a patch as a piece of HTML, with Pester tests.
- Added `Save-HeadStartReport`: writes the text of one report to its file, with Pester tests. `Export-HeadStartCsvReport` uses it.
- Added `ConvertTo-HeadStartHtmlFindingList`: writes every finding of a run as one HTML table, with Pester tests.
- Added `Export-HeadStartHtmlReport`: writes the HTML report of a run as one page that opens offline, with Pester tests and a saved expected report.
- Added the setting `HtmlMaxFindings`: the most rows in the table with all findings of the HTML report. The report says so when there are more.
- Added a progress bar to `Get-HeadStartNvdCvss`: how many CVEs are looked up in the NVD.
- Added `Initialize-HeadStartFolder`: creates a folder and checks that files can be written in it, with Pester tests.
- Added `Receive-HeadStartOutput`: writes the warnings and errors of a step to the log and passes everything on, with Pester tests.
- Added `Invoke-HeadStart`, the first public function: a complete run, from the host list to the reports, with Pester tests.
- Added the usage of `Invoke-HeadStart` to the README, and replaced its list of internal functions by a short status.
- Changed the warnings of `Get-HeadStartDebianPackage` about running services: they name the port too, because hosts can share an address.

## 2026-12-14

- Added `Invoke-HeadStartEnrichment`: adds the CVSS score, the KEV status, the score and the explanation to the findings, and gives the state of the NVD and KEV, with Pester tests.
- Added `Get-HeadStartRanking`: puts the scored findings in order of priority, with Pester tests on an order worked out by hand.

## 2026-12-12

- Added `Get-HeadStartKevFactor`: the KEV factor of a finding, 1 on the CISA KEV catalog, 0 not on it, 0.5 unknown, with Pester tests.
- Added `Get-HeadStartUsageFactor`: the usage factor of a finding, 1 when its package runs a service, 0 when not, 0.5 unknown, with Pester tests.
- Added the settings `ScoreWeightSeverity` (default 0.5), `ScoreWeightKev` (default 0.3) and `ScoreWeightUsage` (default 0.2), each 0 to 100 and at least one more than 0.
- Added `Get-HeadStartScore`: the score of a finding, 0 to 100, as the weighted average of its factors, with Pester tests.
- Added `Get-HeadStartScoreExplanation`: the plain-language text that says why a finding has its score, with Pester tests.

## 2026-12-11

- Added `ConvertFrom-HeadStartOsvRecord`: reads the CVEs and the fixed version for one installed package version from an OSV record, with Pester tests on four more saved OSV records.
- Tested with PowerShell 7.6.11.
- Added `Invoke-HeadStartOsvMatching`: turns the collected packages into findings with OSV (vulnerable, not vulnerable or not assessed) and gives the state of OSV, with Pester tests.
- Changed `New-HeadStartFinding`: a `Vulnerable` finding may have no CVE when its OSV record names none or could not be fetched; it still needs `OsvIds`.
- Added `ConvertFrom-HeadStartNvdCve`: picks one CVSS score from one CVE of an NVD answer, with Pester tests and a saved NVD answer as fixture.
- Added the settings `NvdApiUrl` (default `https://services.nvd.nist.gov`, checked as an https address) and `NvdBatchSize` (default 100, 1 to 100).
- Added `Get-HeadStartNvdCvss`: asks the NVD for the CVSS score of each CVE in batches through the cache, with the API key when there is one, and gives the state of the NVD, with Pester tests.
- Added the setting `KevCatalogUrl` (default the CISA KEV JSON file, checked as an https address).
- Added `Get-HeadStartKevCatalog`: downloads the CISA KEV catalog through the cache and gives the set of CVE IDs on it and the state of the catalog, with Pester tests and the catalog shortened to three entries as fixture.
- Added settings that take a number with decimals (a `double`), and the setting `AssumedCvss` (default 7.0, 0 to 10).
- Added `Get-HeadStartSeverityFactor`: the severity factor of a finding, its CVSS score / 10, or `AssumedCvss` / 10 without a score, with Pester tests.

## 2026-12-10

- Added `Group-HeadStartPackageVersion`: groups packages into unique lookup keys of ecosystem, source package and source version, sorted in ordinal order, with Pester tests.
- Added the settings `OsvApiUrl` (default `https://api.osv.dev`, checked as an https address) and `OsvBatchSize` (default 1000, 1 to 1000).
- Added `Invoke-HeadStartOsvQueryBatch`: asks OSV which vulnerabilities affect each lookup key, in batches, following every page, with Pester tests and saved OSV answers as fixtures.
- Added `-WithoutVersion` to `Invoke-HeadStartOsvQueryBatch`: shows whether OSV has any record of a package in its ecosystem.
- Added `Get-HeadStartOsvRecord`: fetches the full OSV record of one vulnerability ID through the cache, with Pester tests and a saved record as fixture.
- Fixed: `Invoke-HeadStartOsvQueryBatch` refuses an answer that is a JSON list around one answer object.
- Added the setting `OsvMaxParallelRequests` (default 8, 1 to 32).
- Added `Get-HeadStartOsvRecordSet`: fetches the OSV record of many IDs, each once, with a fixed number of parallel workers and a progress bar, with Pester tests.
- Added `Compare-HeadStartDebianVersion`: compares two Debian version numbers by the rules of Debian Policy, with Pester tests checked against dpkg.

## 2026-12-09

- Added the setting `MaxParallelHosts` (default 10, 1 to 64).
- Added `Invoke-HeadStartCollection`: collects every Ready host, up to `MaxParallelHosts` at the same time, with a progress bar, and returns the hosts and packages in host order, with Pester tests.
- Added `Get-HeadStartRetryDelay`: the seconds to wait before the next attempt of an HTTP request, from the `Retry-After` value (seconds or HTTP date) or a doubling delay, never longer than a maximum, with Pester tests.
- Added the settings `HttpTimeoutSeconds` (default 30), `HttpMaxAttempts` (default 4), `HttpRetryDelaySeconds` (default 2) and `HttpMaxRetryWaitSeconds` (default 120).
- Added `Invoke-HeadStartHttpRequest`: one HTTPS request with a time limit per attempt, retries after HTTP 429, server errors, time-outs and connection failures, no redirects, and an error with its own ID for each kind of failure, with Pester tests.
- Added `Wait-HeadStartRateLimit`: keeps a minimum gap between two requests to the same data source, with Pester tests.
- Added the setting `CachePath` (default `cache`).
- Added `Get-HeadStartCacheFile`: the path of the cache file for one request, named after the SHA-256 hash of the request, with Pester tests.
- Added `Save-HeadStartCacheEntry`: saves one answer with the time it arrived, through a temporary file, with Pester tests.
- Added the setting `CacheMaxAgeHours` (default 24).
- Added `Get-HeadStartCacheEntry`: reads a saved answer back with its age and whether it is still fresh; a damaged file is ignored with a warning, with Pester tests.
- Added `Invoke-HeadStartApiRequest`: one request to a data source through the cache and the rate limit, with an older saved answer when the source cannot be reached, with Pester tests.
- Added the settings `NvdApiKeySecretName` (default `HeadStart-NvdApiKey`), `NvdIntervalMilliseconds` (default 6000) and `NvdApiKeyIntervalMilliseconds` (default 600).
- Added `Get-HeadStartNvdAccess`: the NVD API key from a SecretManagement vault and the gap between NVD requests; without a usable key one warning and the slower gap, with Pester tests.
- Added the NVD API key steps to the README.

## 2026-12-08

- Added the setting `CommandTimeoutSeconds` (default 60, at least `ConnectTimeoutSeconds`).
- Changed `Invoke-HeadStartSsh`: runs ssh through `Invoke-HeadStartProcess` with a time limit per command and writes `HeadStartSshTimedOut` when it is reached; `-TimeoutSeconds` renamed to `-ConnectTimeoutSeconds`.
- Changed `Test-HeadStartHost`: passes `CommandTimeoutSeconds` to ssh; a host where ssh does not finish in time gets `LoginFailed`.
- Added `ConvertFrom-HeadStartDpkgOutput`: reads the `dpkg-query` package list into name, version, source name and source version per installed package, checks every value and reports an invalid line with its line number, with Pester tests.
- Added `dpkg-query` fixtures of Debian 12, Ubuntu 24.04 and Debian 12 with a second architecture and a removed package.
- Added `ConvertFrom-HeadStartServiceOutput`: reads the list of running services into the names of the packages that run them, checks every value and reports an invalid line with its line number, with Pester tests.
- Added service list fixtures of Debian 12 with systemd and of a host without systemd.
- Changed `Invoke-HeadStartSsh`: new fixed commands `DpkgPackages` and `RunningServices`.
- Added `Get-HeadStartDebianPackage`: collects the packages of a Debian or Ubuntu host as `HeadStart.Package` objects with `Running` from the running services, with Pester tests.
- Added `Invoke-HeadStartHostCollection`: runs the collector for the operating system of a host and turns a failure into a host with status `CollectFailed`, with Pester tests.

## 2026-12-07

- Added `Get-HeadStartEcosystem`: turns the os-release fields into an OSV ecosystem name (`Debian:12`, `Ubuntu:22.04:LTS`) and refuses other systems with a reason, with Pester tests.
- Added `Invoke-HeadStartSsh`: runs one fixed command on a host over ssh and gives each kind of failure its own error and reason, with Pester tests on saved ssh results.
- Changed `ConnectTimeoutSeconds`: also the time limit for the SSH port check and an SSH connection.
- Added `Test-HeadStartHost`: checks a host in four steps (name, SSH port, key login with os-release, operating system) and returns it with a status and a reason, with Pester tests.
- Added `Invoke-HeadStartProcess`: runs a program with a time limit, an empty standard input and its arguments passed one by one, and stops it with every process it started when the time is up, with Pester tests.

## 2026-12-06

- Added `config/HeadStart.Config.psd1` with the settings `DefaultPort`, `LogPath` and `LogLevel`.
- Config file renamed to `HeadStart.Config.psd1` (the module manifest needs `HeadStart.psd1`).
- Added `Import-HeadStartConfig`: reads and checks the settings into a `HeadStart.Config` object, with Pester tests.
- Added `Write-HeadStartLog`: writes one line per message to a log file per run, with a minimum level, with Pester tests.
- Added `Test-HeadStartAddress`: checks that an address is an IPv4 address, an IPv6 address or a host name, with Pester tests.
- Changed `New-HeadStartHost`: refuses an invalid address or user name.
- Added `Import-HeadStartHostList`: reads and checks the CSV host list (`Address`, `User`, optional `Port`) into `HeadStart.Host` objects, with Pester tests.
- Added the setting `ConnectTimeoutSeconds` (default 5).
- Added `Invoke-HeadStartHostNameLookup` and `Resolve-HeadStartHostName`: looks up the IP addresses of a host within `ConnectTimeoutSeconds`, with Pester tests.
- Added `ConvertFrom-HeadStartOsRelease`: reads an os-release file into names and values without running it, with Pester tests.
- Added os-release fixtures of Debian testing, Kali rolling and Rocky Linux 9.

## 2026-12-03

- Added `docs/ANALYSIS.md`: package version measurements on seven Debian and Ubuntu images.
- Added OSV ecosystem names and test queries to `docs/ANALYSIS.md`.
- Added `/etc/os-release` fixtures with their OSV ecosystem names.
- Added the count of CVEs without a CVSS score to `docs/ANALYSIS.md`.
- Added the Shodan CVEDB test to `docs/ANALYSIS.md`.
- Corrected the CVSS conclusion: split by source package, most unscored CVEs come from `linux-libc-dev`.
- Added the comparison with existing tools and the SWOT to `docs/ANALYSIS.md`.
- Added `New-HeadStartHost`: creates `HeadStart.Host` objects, with Pester tests.
- Added `New-HeadStartPackage`: creates `HeadStart.Package` objects, with Pester tests.
- Added `New-HeadStartFinding`: creates `HeadStart.Finding` objects, with Pester tests.
- Added `New-HeadStartAction`: creates `HeadStart.Action` objects from findings, with Pester tests.
- Added `New-HeadStartSource`: creates `HeadStart.Source` objects for the state of a data source, with Pester tests.
- Added `New-HeadStartRunResult`: creates `HeadStart.RunResult` objects and checks that their objects belong together, with Pester tests.

## 2026-12-02

- Added `.gitignore` for reports, logs, cache, local files and test output.
- Added PSScriptAnalyzer settings: all default rules, comment-based help on every function, OTBS formatting.
- Added README, architecture, design and references documents.
- Added license (MIT), code of conduct and security policy.
- Added `.gitattributes`: LF line endings for every text file.
- Disabled the `PSUseCorrectCasing` analyzer rule (random crash in PSScriptAnalyzer 1.25.0).
- Added the empty HeadStart module (manifest version 0.1.0, root module) and its Pester tests.
- Module requires PowerShell 7.6, the tested version.
- Added `build.ps1` with the tasks Analyze, Test, Test-Integration and All.
