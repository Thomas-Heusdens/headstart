# HeadStart

Know which vulnerable software to patch first.

HeadStart is a PowerShell 7 module that determines, for a list of Linux servers, which installed software has a known vulnerability and which update to apply first. It works agentless over SSH: nothing is installed or changed on the servers.

**Status:** version 0.1.0. One command, `Invoke-HeadStart`, runs a complete scan of Debian and Ubuntu servers and writes an HTML and a CSV report. Project for the course System Automation & Scripting, by Thomas Heusdens.

## Why

An attacker who sees `Server: Apache/2.2.8` looks the version up and finds known flaws within minutes. An administrator with hundreds of servers cannot do that by hand, and cannot patch everything at once. HeadStart does the lookup for every server and turns the result into one ranked list of updates: "update openssl on 340 hosts: closes 12 CVEs, 2 of which are actively exploited".

## Requirements

| Tool | Tested version | Needed for |
| --- | --- | --- |
| PowerShell | 7.6.11 on Windows 11 (7.6 or newer) | everything |
| OpenSSH client (`ssh` on the PATH) | 9.5p2 | everything |
| Microsoft.PowerShell.SecretManagement and SecretStore | 1.1.2 and 1.0.6 | only the NVD API key (optional) |
| Pester | 5.9.1 (5.x required: the tests use Pester 5 syntax) | only the tests |
| PSScriptAnalyzer | 1.25.0 | only the static analysis |
| Docker Engine with Compose | 29.10.2 with 5.8.1 (Engine 28 or newer) | only the integration test |

The computer that runs HeadStart needs SSH access to the servers and `https` access to `api.osv.dev`, `services.nvd.nist.gov` and `www.cisa.gov`. The servers need nothing extra.

## Installation

```powershell
git clone https://github.com/Thomas-Heusdens/headstart.git
Set-Location headstart
```

That is all HeadStart needs. To run the quality checks too:

```powershell
Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser
Install-PSResource -Name Pester -Version '[5.0,6.0)' -Scope CurrentUser
```

`Install-PSResource` asks whether you trust the PowerShell Gallery; answer `Y`.

### NVD API key (optional)

With an NVD API key, HeadStart may send ten times as many requests to NVD. It reads the key with `Get-Secret` under the name in the `NvdApiKeySecretName` setting (`HeadStart-NvdApiKey`); without a key it goes on more slowly, with a warning. The key never goes in a file of this project. Request a free key at [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key), then put it in a vault:

```powershell
Install-PSResource -Name Microsoft.PowerShell.SecretManagement, Microsoft.PowerShell.SecretStore -Scope CurrentUser
Register-SecretVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault
Set-Secret -Name 'HeadStart-NvdApiKey'
```

`Register-SecretVault` is only needed when no vault is registered yet (R66). `Set-Secret` without a value asks for the key and hides it while it is typed, so it never lands in the command history (R65). The first time, SecretStore also asks you to choose a password for the vault. Unlock the vault in the same PowerShell window before a run, with `Unlock-SecretStore`. HeadStart never asks for the password: with a locked vault it goes on without the key, with a warning.

## Usage

**1. Prepare the servers.** Every server needs an account without administrator rights that logs in with your SSH key. Log in once by hand, so that the host key of the server is known, and check the fingerprint that ssh shows:

```powershell
ssh scanuser@host01.example.test
```

ssh uses your own `~/.ssh/config`. For a separate key and `known_hosts` file, put them in another ssh configuration file and give its path in the setting `SshConfigPath`.

**2. Make the host list.** A CSV file with the columns `Address` and `User`, and optionally `Port` (22 when left out). A name that ends in `.local.csv` stays out of Git. Never put a password in it.

```csv
Address,User,Port
host01.example.test,scanuser,
192.0.2.10,scanuser,2222
```

**3. Run HeadStart** from the root of the repository:

```powershell
Import-Module ./src/HeadStart/HeadStart.psd1
Invoke-HeadStart -HostListPath ./hosts.local.csv
```

It shows the status of every host and where the reports are:

```text
1 of 2 hosts scanned:
  host01.example.test:22  Ready (Debian:12)
  192.0.2.10:2222         PortUnreachable: Port 2222 on '192.0.2.10' did not answer within 5 second(s). ...
Report: .../reports/HeadStart-20261221-101530.html
Report: .../reports/HeadStart-20261221-101530.csv
Log:    .../logs/HeadStart-20261221-101530.log
```

The HTML report has a summary, the action list (the updates to install, and what has no patch yet) and a table with the findings, the most urgent first: at most 10,000, a limit you can change with the setting `HtmlMaxFindings`. The CSV report always has all findings, to filter in a spreadsheet. A host that could not be scanned is in the HTML report with the reason: nothing is known about it.

The start of the HTML report, from a scan of the test hosts in `docker/`:

![HeadStart report: a summary in plain language, eight key figures, the host that could not be scanned, the age of the data and the first update to install](docs/images/sample-report.png)

**What the result does not tell you:**

- "Packages that could not be checked" are packages that OSV does not know. They are not safe, only unknown.
- A vulnerability is reported when OSV lists it for the installed version. Debian rates some of these as "unimportant", mostly because they do not affect the Debian package in practice (R83). HeadStart does not use that rating, so check a CVE in the [Debian security tracker](https://security-tracker.debian.org/tracker/) before you take a big step because of it.

| Parameter | Use |
| --- | --- |
| `-HostListPath` | the host list |
| `-Delimiter ';'` | for a host list with semicolons |
| `-ConfigPath` | a configuration file, such as [config/HeadStart.Config.psd1](config/HeadStart.Config.psd1), which explains every setting |
| `-Setting @{ ReportPath = 'D:/reports' }` | changes settings for one run; wins over the file |
| `-PassThru` | also returns the result as an object |
| `-InformationAction Ignore` | hides the lines on the screen, for a scheduled run |

`Get-Help Invoke-HeadStart -Full` shows the details.

## Quality checks

From the repository root:

| Command | Runs |
| --- | --- |
| `./build.ps1` | Static analysis and unit tests |
| `./build.ps1 -Task Analyze` | Static analysis only (0 findings required) |
| `./build.ps1 -Task Test` | Unit tests only |
| `./build.ps1 -Task Test-Integration` | Integration test: starts the test hosts in `docker/`, scans them for real and removes them again. Needs Docker and internet access; takes one to two minutes, longer the first time |
| `./build.ps1 -Task All` | Everything |

The script ends with a summary per task and exits with code 0 when everything passed, 1 when something failed. `Get-Help ./build.ps1` shows the details.

## Project structure

```
src/HeadStart/                 the module
config/                        settings (HeadStart.Config.psd1), never secrets
docker/                        test hosts to scan, as Docker containers
tests/Unit/                    unit tests
tests/Integration/             integration test against the test hosts in docker/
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

- [OSV.dev API](https://google.github.io/osv.dev/post-v1-querybatch/): which vulnerabilities a package version has (R16)
- [NVD vulnerability API](https://nvd.nist.gov/developers/vulnerabilities): the CVSS scores (R18)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): which vulnerabilities are actively exploited (R70)
- [PSScriptAnalyzer documentation](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/using-scriptanalyzer) (R1)
- [CodeFormattingOTBS preset](https://raw.githubusercontent.com/PowerShell/PSScriptAnalyzer/main/Engine/Settings/CodeFormattingOTBS.psd1) (R2)

All sources: [docs/REFERENCES.md](docs/REFERENCES.md).

## Use of AI

Claude Code was used to help me write code, tests and documentation, in small steps.
