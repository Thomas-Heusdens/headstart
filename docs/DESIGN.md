# Design

The design choices in HeadStart: the alternatives considered, the choice, and why.

## Static analysis rule set

- **Alternatives:** PSScriptAnalyzer's default rules at Error and Warning only; the built-in `PSGallery` preset; all default rules at every severity plus formatting rules.
- **Choice:** the last one, in `PSScriptAnalyzerSettings.psd1`: every default rule at Error, Warning and Information, comment-based help required on private functions too, and the formatting rules of the official OTBS preset (R1, R2).
- **Why:** the missing-help rule has severity Information and only checks exported functions by default, so the other two options never require help on every function. The formatting rules make every file look the same. Any finding counts as a failure.
- **Exception:** `PSUseCorrectCasing` (correct capitals in command names) is disabled. In PSScriptAnalyzer 1.25.0 it crashes the analysis at random, on any file (R7). Retrying after a crash was the alternative, but the plain `Invoke-ScriptAnalyzer` command could still fail. PowerShell ignores case, so only a cosmetic check is lost.
