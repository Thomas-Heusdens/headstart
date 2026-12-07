# References

Every source that something in this project is based on; code adapted from a source points here with `# Adapted from [Rn]`.

| ID | Source | Accessed | Used in |
| --- | --- | --- | --- |
| R1 | [PSScriptAnalyzer documentation](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/using-scriptanalyzer) and [rule pages](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/readme) (Microsoft Learn) | 2026-12-02 | `PSScriptAnalyzerSettings.psd1`, `docs/DESIGN.md`, `src/HeadStart/Private/New-HeadStartAction.ps1`, `New-HeadStartFinding.ps1`, `New-HeadStartHost.ps1`, `New-HeadStartPackage.ps1`, `New-HeadStartRunResult.ps1`, `New-HeadStartSource.ps1` (suppressing a rule) |
| R2 | [CodeFormattingOTBS.psd1](https://raw.githubusercontent.com/PowerShell/PSScriptAnalyzer/main/Engine/Settings/CodeFormattingOTBS.psd1) (PSScriptAnalyzer repository) | 2026-12-02 | `PSScriptAnalyzerSettings.psd1` (formatting rules copied) |
| R3 | [MIT License](https://choosealicense.com/licenses/mit/) (Choose a License) | 2026-12-02 | `LICENSE` |
| R4 | [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/) | 2026-12-02 | `CODE_OF_CONDUCT.md` |
| R5 | [Privately reporting a security vulnerability](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) (GitHub Docs) | 2026-12-02 | `SECURITY.md` |
| R6 | [gitattributes documentation](https://git-scm.com/docs/gitattributes) (Git), section "End-of-line conversion" | 2026-12-02 | `.gitattributes` |
| R7 | [UseCorrectCasing gets NullReferenceException from CommandInfo.get_Parameters](https://github.com/PowerShell/PSScriptAnalyzer/issues/1708) (PSScriptAnalyzer issue #1708) | 2026-12-02 | `PSScriptAnalyzerSettings.psd1`, `docs/DESIGN.md` (reason `PSUseCorrectCasing` is disabled) |
| R8 | [New-ModuleManifest](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/new-modulemanifest) and [How to write a PowerShell module manifest](https://learn.microsoft.com/en-us/powershell/scripting/developer/module/how-to-write-a-powershell-module-manifest) (Microsoft Learn) | 2026-12-02 | `src/HeadStart/HeadStart.psd1` (generated, then trimmed) |
| R9 | [Export-ModuleMember](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/export-modulemember) (Microsoft Learn) | 2026-12-02 | `src/HeadStart/HeadStart.psm1` |
| R10 | [about_Automatic_Variables](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_automatic_variables) (Microsoft Learn) | 2026-12-02 | `src/HeadStart/HeadStart.psm1`, `tests/Unit/HeadStart.Module.Tests.ps1` (`$PSScriptRoot`) |
| R11 | [Configuration, Pester v5](https://pester.dev/docs/v5/usage/configuration) (pester.dev) | 2026-12-02 | `build.ps1` |
| R12 | [dpkg-query(1)](https://manpages.debian.org/bookworm/dpkg/dpkg-query.1.en.html) (Debian Manpages, bookworm) | 2026-12-03 | `docs/ANALYSIS.md` (output format, virtual fields, status abbreviations) |
| R13 | [Open Source Vulnerability format, affected[].package field](https://ossf.github.io/osv-schema/#affectedpackage-field) (OpenSSF) | 2026-12-03 | `docs/ANALYSIS.md`, `tests/Fixtures/os-release/Ecosystems.psd1`, `src/HeadStart/Private/Get-HeadStartEcosystem.ps1`, `docs/DESIGN.md` (Debian and Ubuntu ecosystem names) |
| R14 | [OSV ecosystems list](https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt) (OSV.dev) | 2026-12-03 | `docs/ANALYSIS.md` |
| R15 | [POST /v1/query](https://google.github.io/osv.dev/post-v1-query/) (OSV.dev API documentation) | 2026-12-03 | `docs/ANALYSIS.md` (test queries) |
| R16 | [POST /v1/querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) (OSV.dev API documentation) | 2026-12-03 | `docs/ANALYSIS.md` (batch query, pagination) |
| R17 | [GET /v1/vulns/{id}](https://google.github.io/osv.dev/get-v1-vulns/) (OSV.dev API documentation) | 2026-12-03 | `docs/ANALYSIS.md` |
| R18 | [Vulnerability APIs](https://nvd.nist.gov/developers/vulnerabilities) (NVD) | 2026-12-03 | `docs/ANALYSIS.md` (CVE API 2.0, `cveIds`, CVSS metrics, KEV fields) |
| R19 | [Getting Started](https://nvd.nist.gov/developers/start-here) (NVD developers) | 2026-12-03 | `docs/ANALYSIS.md` (rate limits, pause between requests) |
| R20 | [CVEDB API - Fast Vulnerability Lookups](https://cvedb.shodan.io/) (Shodan) | 2026-12-03 | `docs/ANALYSIS.md` (fields, cost, update frequency) |
| R21 | [CVEDB API documentation](https://cvedb.shodan.io/docs) (Shodan) | 2026-12-03 | `docs/ANALYSIS.md` (endpoints, pagination) |
| R22 | [9 Scanning a System, OPENVAS SCAN – GOS 24.10](https://docs.greenbone.net/GSM-Manual/gos-24.10/en/scanning.html) (Greenbone) | 2026-12-03 | `docs/ANALYSIS.md` |
| R23 | [10 Reports and Vulnerability Management, OPENVAS SCAN – GOS 24.10](https://docs.greenbone.net/GSM-Manual/gos-24.10/en/reports.html) (Greenbone) | 2026-12-03 | `docs/ANALYSIS.md` (EPSS in results) |
| R24 | [future-architect/vuls](https://github.com/future-architect/vuls) (GitHub) | 2026-12-03 | `docs/ANALYSIS.md` |
| R25 | [Tutorial - Vulsctl](https://vuls.io/docs/en/tutorial-vulsctl-docker.html) (Vuls) | 2026-12-03 | `docs/ANALYSIS.md` |
| R26 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) (GitHub) | 2026-12-03 | `docs/ANALYSIS.md` |
| R27 | [New Nessus Remediation Report Now Available](https://www.tenable.com/blog/new-nessus-remediation-report-now-available) (Tenable blog, 2013) | 2026-12-03 | `docs/ANALYSIS.md` |
| R28 | [Industry-First Remediation Prioritization that Considers Impact and Effort](https://mondoo.com/blog/industry-first-remediation-prioritization-that-considers-impact-and-effort) (Mondoo blog) | 2026-12-03 | `docs/ANALYSIS.md` |
| R29 | [Pricing](https://mondoo.com/pricing) (Mondoo) | 2026-12-03 | `docs/ANALYSIS.md` |
| R30 | [NIS2](https://ccb.belgium.be/regulation/nis2) (Centre for Cybersecurity Belgium) | 2026-12-03 | `docs/ANALYSIS.md` |
| R31 | [Directive (EU) 2022/2555 (NIS2 Directive)](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) (EUR-Lex), Article 21 | 2026-12-03 | `docs/ANALYSIS.md` |
| R32 | [Security Data](https://access.redhat.com/security/data) (Red Hat Customer Portal), section "OSV Records" | 2026-12-03 | `docs/ANALYSIS.md` |
| R33 | [about_Functions_Advanced_Parameters](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_functions_advanced_parameters) (Microsoft Learn), sections "PSTypeName attribute" and "ValidateScript validation attribute" | 2026-12-03, 2026-12-06 | `src/HeadStart/Private/New-HeadStartPackage.ps1`, `Write-HeadStartLog.ps1` (`ErrorMessage`), `docs/DESIGN.md` |
| R34 | [Import-PowerShellDataFile](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/import-powershelldatafile) (Microsoft Learn) | 2026-12-06 | `src/HeadStart/Private/Import-HeadStartConfig.ps1`, `docs/DESIGN.md` (reading the configuration file as data) |
| R35 | [CWE-117: Improper Output Neutralization for Logs](https://cwe.mitre.org/data/definitions/117.html) (MITRE) | 2026-12-06 | `src/HeadStart/Private/Write-HeadStartLog.ps1`, `docs/DESIGN.md` (line breaks replaced against log forging) |
| R36 | [Custom date and time format strings](https://learn.microsoft.com/en-us/dotnet/standard/base-types/custom-date-and-time-format-strings) (Microsoft Learn, .NET) | 2026-12-06 | `src/HeadStart/Private/Write-HeadStartLog.ps1`, `docs/DESIGN.md` (time stamp and file name format, `zzz` offset) |
| R37 | [RFC 1123: Requirements for Internet Hosts -- Application and Support](https://www.rfc-editor.org/rfc/rfc1123) (RFC Editor), section 2.1 | 2026-12-06 | `src/HeadStart/Private/Test-HeadStartAddress.ps1`, `docs/DESIGN.md` (labels may start with a digit) |
| R38 | [RFC 3696: Application Techniques for Checking and Transformation of Names](https://www.rfc-editor.org/rfc/rfc3696) (RFC Editor), section 2 | 2026-12-06 | `src/HeadStart/Private/Test-HeadStartAddress.ps1`, `docs/DESIGN.md` (label characters and lengths, top-level label not all-numeric) |
| R39 | [useradd(8)](https://manpages.debian.org/bookworm/passwd/useradd.8.en.html) (Debian Manpages, bookworm), section "Caveats" | 2026-12-06 | `src/HeadStart/Private/New-HeadStartHost.ps1`, `docs/DESIGN.md` (user name characters and length) |
| R40 | [inet(3)](https://man7.org/linux/man-pages/man3/inet_aton.3.html) (Linux manual page) | 2026-12-06 | `src/HeadStart/Private/Test-HeadStartAddress.ps1`, `docs/DESIGN.md` (leading zero read as octal) |
| R41 | [Dns.GetHostAddressesAsync Method](https://learn.microsoft.com/en-us/dotnet/api/system.net.dns.gethostaddressesasync) (Microsoft Learn, .NET) | 2026-12-06 | `src/HeadStart/Private/Invoke-HeadStartHostNameLookup.ps1`, `tests/Unit/Private/Invoke-HeadStartHostNameLookup.Tests.ps1`, `docs/DESIGN.md` (no time limit; an IP address is returned without a query) |
| R42 | [Task.Wait Method](https://learn.microsoft.com/en-us/dotnet/api/system.threading.tasks.task.wait) (Microsoft Learn, .NET) | 2026-12-06 | `src/HeadStart/Private/Resolve-HeadStartHostName.ps1`, `docs/DESIGN.md` (wait with a time limit; a failed task throws) |
| R43 | [Resolve-DnsName](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname) (Microsoft Learn, DnsClient module) | 2026-12-06 | `docs/DESIGN.md` (alternative not chosen) |
| R44 | [os-release](https://www.freedesktop.org/software/systemd/man/latest/os-release.html) (freedesktop.org, systemd manual) | 2026-12-06 | `src/HeadStart/Private/ConvertFrom-HeadStartOsRelease.ps1` (name pattern from the example parser), `src/HeadStart/Private/Get-HeadStartEcosystem.ps1` (characters of an ID), `docs/DESIGN.md` (format, quoting, comments, repeated names, ID characters) |
| R45 | [ssh(1)](https://man.openbsd.org/ssh.1) (OpenBSD manual pages) | 2026-12-07 | `src/HeadStart/Private/Invoke-HeadStartSsh.ps1`, `docs/DESIGN.md` (`-l`, `-p`, `-o`, exit status 255) |
| R46 | [ssh_config(5)](https://man.openbsd.org/ssh_config.5) (OpenBSD manual pages) | 2026-12-07 | `src/HeadStart/Private/Invoke-HeadStartSsh.ps1`, `docs/DESIGN.md` (`BatchMode`, `ConnectTimeout`, `StrictHostKeyChecking`) |
| R47 | [about_Preference_Variables](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_preference_variables) (Microsoft Learn), section `$PSNativeCommandUseErrorActionPreference` | 2026-12-07 | `src/HeadStart/Private/Invoke-HeadStartSsh.ps1`, `docs/DESIGN.md` |
