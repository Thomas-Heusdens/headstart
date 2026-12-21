# HeadStart

Know which vulnerable software to patch first.

HeadStart is a PowerShell 7 module that determines, for a list of Linux servers, which installed software has a known vulnerability and which update to apply first. It works agentless over SSH: nothing is installed or changed on the servers.

**Status:** in development. The repository contains the module with its first internal functions (`New-HeadStartHost`, `New-HeadStartPackage`, `New-HeadStartFinding`, `New-HeadStartAction`, `New-HeadStartSource`, `New-HeadStartRunResult`, `Import-HeadStartConfig`, `Write-HeadStartLog`, `Test-HeadStartAddress`, `Import-HeadStartHostList`, `Invoke-HeadStartHostNameLookup`, `Resolve-HeadStartHostName`, `ConvertFrom-HeadStartOsRelease`, `Get-HeadStartActionList`, `Get-HeadStartCacheEntry`, `Get-HeadStartCacheFile`, `Get-HeadStartEcosystem`, `Get-HeadStartKevCatalog`, `Get-HeadStartKevFactor`, `Get-HeadStartNvdAccess`, `Get-HeadStartNvdCvss`, `Get-HeadStartOsvRecord`, `Get-HeadStartOsvRecordSet`, `Get-HeadStartRanking`, `Get-HeadStartRetryDelay`, `Get-HeadStartScore`, `Get-HeadStartScoreExplanation`, `Get-HeadStartSeverityFactor`, `Get-HeadStartUsageFactor`, `Group-HeadStartPackageVersion`, `Invoke-HeadStartApiRequest`, `Invoke-HeadStartEnrichment`, `Invoke-HeadStartHttpRequest`, `Invoke-HeadStartOsvMatching`, `Invoke-HeadStartOsvQueryBatch`, `Wait-HeadStartRateLimit`, `Save-HeadStartCacheEntry`, `Save-HeadStartReport`, `Compare-HeadStartDebianVersion`, `ConvertFrom-HeadStartDpkgOutput`, `ConvertFrom-HeadStartNvdCve`, `ConvertFrom-HeadStartOsvRecord`, `ConvertFrom-HeadStartServiceOutput`, `ConvertTo-HeadStartFindingRow`, `ConvertTo-HeadStartHtmlActionList`, `ConvertTo-HeadStartHtmlFindingList`, `ConvertTo-HeadStartHtmlSummary`, `Export-HeadStartCsvReport`, `Export-HeadStartHtmlReport`, `Get-HeadStartDebianPackage`, `Invoke-HeadStartHostCollection`, `Invoke-HeadStartCollection`, `Invoke-HeadStartSsh`, `Test-HeadStartHost`, `Invoke-HeadStartProcess`) and their tests, the configuration file, the quality checks, the analysis and the documentation. Project for the course System Automation & Scripting, by Thomas Heusdens.

## Why

An attacker who sees `Server: Apache/2.2.8` looks the version up and finds known flaws within minutes. An administrator with hundreds of servers cannot do that by hand, and cannot patch everything at once. HeadStart does the lookup for every server and turns the result into one ranked list of updates: "update openssl on 340 hosts: closes 12 CVEs, 2 of which are actively exploited".

## Requirements

| Tool | Tested version |
| --- | --- |
| PowerShell | 7.6.11 (Windows 11) |
| PSScriptAnalyzer | 1.25.0 |
| Pester | 5.9.1 (5.x required: the tests use Pester 5 syntax) |
| Microsoft.PowerShell.SecretManagement | 1.1.2 (optional: only for the NVD API key) |

## Installation (development)

```powershell
Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser
Install-PSResource -Name Pester -Version '[5.0,6.0)' -Scope CurrentUser
git clone https://github.com/Thomas-Heusdens/headstart.git
```

### NVD API key (optional)

With an NVD API key, HeadStart may send ten times as many requests to NVD. It reads the key with `Get-Secret` under the name in the `NvdApiKeySecretName` setting (`HeadStart-NvdApiKey`); without a key it goes on more slowly, with a warning. The key never goes in a file of this project.

```powershell
Install-PSResource -Name Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore -Scope CurrentUser
Register-SecretVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault
Set-Secret -Name 'HeadStart-NvdApiKey'
```

`Register-SecretVault` is only needed when no vault is registered yet (R66). `Set-Secret` without a value asks for the key and hides it while it is typed, so it never lands in the command history (R65). A vault with a password must be unlocked before the run, for example with `Unlock-SecretStore`.

## Quality checks

From the repository root:

| Command | Runs |
| --- | --- |
| `./build.ps1` | Static analysis and unit tests |
| `./build.ps1 -Task Analyze` | Static analysis only (0 findings required) |
| `./build.ps1 -Task Test` | Unit tests only |
| `./build.ps1 -Task Test-Integration` | Integration tests in `tests/Integration` |
| `./build.ps1 -Task All` | Everything |

The script ends with a summary per task and exits with code 0 when everything passed, 1 when something failed. `Get-Help ./build.ps1` shows the details.

## Project structure

```
src/HeadStart/                 the module
config/                        settings (HeadStart.Config.psd1), never secrets
tests/Unit/                    unit tests
tests/Fixtures/                saved real output used as test data
docs/                          analysis, architecture, design choices, references
build.ps1                      quality checks
PSScriptAnalyzerSettings.psd1  static-analysis rules
```

Every file is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Documentation

- [Analysis](docs/ANALYSIS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Design choices](docs/DESIGN.md)
- [References](docs/REFERENCES.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
- [Code of conduct](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1)
- [License](LICENSE) (MIT)

## Key sources

- [PSScriptAnalyzer documentation](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/using-scriptanalyzer) (R1)
- [CodeFormattingOTBS preset](https://raw.githubusercontent.com/PowerShell/PSScriptAnalyzer/main/Engine/Settings/CodeFormattingOTBS.psd1) (R2)

All sources: [docs/REFERENCES.md](docs/REFERENCES.md).
