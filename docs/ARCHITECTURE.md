# Architecture

The files and folders in this repository and what each one is for.

```
HeadStart/
├─ src/HeadStart/
│  ├─ HeadStart.psd1               module manifest: version, requirements, exported functions
│  └─ HeadStart.psm1               loads the files in Private/ and Public/, exports only Public/
├─ tests/
│  ├─ Unit/
│  │  └─ HeadStart.Module.Tests.ps1   Pester tests for the manifest, import and exports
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
