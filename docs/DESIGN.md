# Design

The design choices in HeadStart: the alternatives considered, the choice, and why.

## Static analysis rule set

- **Alternatives:** PSScriptAnalyzer's default rules at Error and Warning only; the built-in `PSGallery` preset; all default rules at every severity plus formatting rules.
- **Choice:** the last one, in `PSScriptAnalyzerSettings.psd1`: every default rule at Error, Warning and Information, comment-based help required on private functions too, and the formatting rules of the official OTBS preset (R1, R2).
- **Why:** the missing-help rule has severity Information and only checks exported functions by default, so the other two options never require help on every function. The formatting rules make every file look the same. Any finding counts as a failure.
- **Exception:** `PSUseCorrectCasing` (correct capitals in command names) is disabled. In PSScriptAnalyzer 1.25.0 it crashes the analysis at random, on any file (R7). Retrying after a crash was the alternative, but the plain `Invoke-ScriptAnalyzer` command could still fail. PowerShell ignores case, so only a cosmetic check is lost.

## Build tasks

- **Alternatives:** separate commands for analysis and tests; one `build.ps1` that always runs every check, including integration tests; one `build.ps1` with tasks and a quick default.
- **Choice:** the last one. `./build.ps1` runs static analysis and unit tests; `-Task` selects `Analyze`, `Test`, `Test-Integration` or `All`. Every selected task runs, also after a failure, and the exit code is 0 only when all passed.
- **Why:** one command to remember, and the default stays fast because unit tests need no network or test servers. Running every task gives the full picture in one go, and the exit code lets a pipeline use the same script.
