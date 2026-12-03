# References

Every source that something in this project is based on; code adapted from a source points here with `# Adapted from [Rn]`.

| ID | Source | Accessed | Used in |
| --- | --- | --- | --- |
| R1 | [PSScriptAnalyzer documentation](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/using-scriptanalyzer) and [rule pages](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/readme) (Microsoft Learn) | 2026-12-02 | `PSScriptAnalyzerSettings.psd1`, `docs/DESIGN.md` |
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
| R13 | [Open Source Vulnerability format, affected[].package field](https://ossf.github.io/osv-schema/#affectedpackage-field) (OpenSSF) | 2026-12-03 | `docs/ANALYSIS.md`, `tests/Fixtures/os-release/Ecosystems.psd1` (Debian and Ubuntu ecosystem names) |
| R14 | [OSV ecosystems list](https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt) (OSV.dev) | 2026-12-03 | `docs/ANALYSIS.md` |
| R15 | [POST /v1/query](https://google.github.io/osv.dev/post-v1-query/) (OSV.dev API documentation) | 2026-12-03 | `docs/ANALYSIS.md` (test queries) |
| R16 | [POST /v1/querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) (OSV.dev API documentation) | 2026-12-03 | `docs/ANALYSIS.md` (batch query, pagination) |
| R17 | [GET /v1/vulns/{id}](https://google.github.io/osv.dev/get-v1-vulns/) (OSV.dev API documentation) | 2026-12-03 | `docs/ANALYSIS.md` |
| R18 | [Vulnerability APIs](https://nvd.nist.gov/developers/vulnerabilities) (NVD) | 2026-12-03 | `docs/ANALYSIS.md` (CVE API 2.0, `cveIds`, CVSS metrics, KEV fields) |
| R19 | [Getting Started](https://nvd.nist.gov/developers/start-here) (NVD developers) | 2026-12-03 | `docs/ANALYSIS.md` (rate limits, pause between requests) |
| R20 | [CVEDB API - Fast Vulnerability Lookups](https://cvedb.shodan.io/) (Shodan) | 2026-12-03 | `docs/ANALYSIS.md` (fields, cost, update frequency) |
| R21 | [CVEDB API documentation](https://cvedb.shodan.io/docs) (Shodan) | 2026-12-03 | `docs/ANALYSIS.md` (endpoints, pagination) |
