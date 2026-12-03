# Architecture

The files and folders in this repository and what each one is for.

```
HeadStart/
├─ src/HeadStart/
│  ├─ HeadStart.psd1               module manifest: version, requirements, exported functions
│  ├─ HeadStart.psm1               loads the files in Private/ and Public/, exports only Public/
│  └─ Private/
│     ├─ New-HeadStartHost.ps1     creates a HeadStart.Host object
│     └─ New-HeadStartPackage.ps1  creates a HeadStart.Package object
├─ tests/
│  ├─ Unit/
│  │  ├─ HeadStart.Module.Tests.ps1   Pester tests for the manifest, import and exports
│  │  └─ Private/
│  │     ├─ New-HeadStartHost.Tests.ps1      Pester tests for New-HeadStartHost
│  │     └─ New-HeadStartPackage.Tests.ps1   Pester tests for New-HeadStartPackage
│  └─ Fixtures/os-release/
│     ├─ *.os-release              saved /etc/os-release of Debian 11, 12, 13 and Ubuntu 22.04, 24.04
│     └─ Ecosystems.psd1           the OSV ecosystem name for each saved file
├─ docs/
│  ├─ ANALYSIS.md                  measurements on real package data
│  ├─ ARCHITECTURE.md              this document
│  ├─ DESIGN.md                    design choices: alternatives, choice, why
│  └─ REFERENCES.md                every source used, and where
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

## Standard objects

Components exchange `[PSCustomObject]` objects with a `PSTypeName`. Each object type has one factory function in `Private/`; it checks every field and returns the fields in a fixed order.

### HeadStart.Host

Created by `New-HeadStartHost`.

| Field | Type | Content |
| --- | --- | --- |
| `Address` | string | host name or IP address |
| `Port` | int | SSH port, 1 to 65535 |
| `User` | string | user name for the SSH login |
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
