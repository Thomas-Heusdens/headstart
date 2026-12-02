# HeadStart

Know which vulnerable software to patch first.

HeadStart is a PowerShell 7 module that determines, for a list of Linux servers, which installed software has a known vulnerability and which update to apply first. It works agentless over SSH: nothing is installed or changed on the servers.

**Status:** in development. The repository contains the static-analysis settings and the documentation. Project for the course System Automation & Scripting, by Thomas Heusdens.

## Why

An attacker who sees `Server: Apache/2.2.8` looks the version up and finds known flaws within minutes. An administrator with hundreds of servers cannot do that by hand, and cannot patch everything at once. HeadStart does the lookup for every server and turns the result into one ranked list of updates: "update openssl on 340 hosts: closes 12 CVEs, 2 of which are actively exploited".

## Requirements

| Tool | Tested version |
| --- | --- |
| PowerShell | 7.6.10 (Windows 11) |
| PSScriptAnalyzer | 1.25.0 |

## Installation (development)

```powershell
Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser
git clone https://github.com/Thomas-Heusdens/headstart.git
```

Run the static analysis from the repository root (0 findings expected):

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

## Project structure

```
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
