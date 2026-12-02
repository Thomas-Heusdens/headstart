# HeadStart

Know which vulnerable software to patch first.

HeadStart is a PowerShell 7 module that determines, for a list of Linux servers, which installed software has a known vulnerability and which update to apply first. It works agentless over SSH: nothing is installed or changed on the servers.

**Status:** in development. The repository contains an empty module with its tests, the static-analysis settings and the documentation. Project for the course System Automation & Scripting, by Thomas Heusdens.

## Why

An attacker who sees `Server: Apache/2.2.8` looks the version up and finds known flaws within minutes. An administrator with hundreds of servers cannot do that by hand, and cannot patch everything at once. HeadStart does the lookup for every server and turns the result into one ranked list of updates: "update openssl on 340 hosts: closes 12 CVEs, 2 of which are actively exploited".

## Requirements

| Tool | Tested version |
| --- | --- |
| PowerShell | 7.6.10 (Windows 11) |
| PSScriptAnalyzer | 1.25.0 |
| Pester | 5.9.1 (5.x required: the tests use Pester 5 syntax) |

## Installation (development)

```powershell
Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser
Install-PSResource -Name Pester -Version '[5.0,6.0)' -Scope CurrentUser
git clone https://github.com/Thomas-Heusdens/headstart.git
```

From the repository root, run the static analysis (0 findings expected) and the unit tests:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Import-Module Pester -MinimumVersion 5.0 -MaximumVersion 5.99.99
Invoke-Pester -Path tests/Unit -Output Detailed
```

`Import-Module` with a version range makes sure Pester 5 is used, not the older Pester 3 that ships with Windows.

## Project structure

```
src/HeadStart/                 the module
tests/Unit/                    unit tests
docs/                          architecture, design choices, references
PSScriptAnalyzerSettings.psd1  static-analysis rules
```

Every file is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Documentation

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
