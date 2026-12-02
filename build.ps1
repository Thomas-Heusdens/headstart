<#
.SYNOPSIS
    Runs the quality checks for HeadStart: static analysis and Pester tests.

.DESCRIPTION
    Without parameters, build.ps1 runs the static analysis (Analyze) and the unit tests (Test).
    Every requested task runs, also when an earlier task failed, and a summary is shown at the end.
    The script exits with code 0 when every task passed and with code 1 when a task failed,
    so it can also be used in an automated pipeline.

.PARAMETER Task
    One or more tasks to run:
    Analyze           PSScriptAnalyzer on every PowerShell file, with PSScriptAnalyzerSettings.psd1.
    Test              Pester unit tests in tests/Unit.
    Test-Integration  Pester integration tests in tests/Integration.
    All               Analyze, Test and Test-Integration.

.EXAMPLE
    ./build.ps1

    Runs Analyze and Test.

.EXAMPLE
    ./build.ps1 -Task Test

    Runs only the unit tests.

.EXAMPLE
    ./build.ps1 -Task All

    Runs every task, including the integration tests.
#>
#Requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Analyze', 'Test', 'Test-Integration', 'All')]
    [string[]]$Task = @('Analyze', 'Test')
)

Set-StrictMode -Version Latest

<#
.SYNOPSIS
    Runs PSScriptAnalyzer on every PowerShell file in a folder and reports whether there were findings.

.DESCRIPTION
    Analyzes all .ps1, .psm1 and .psd1 files under Path, recursively, with the given settings file.
    Findings are shown as a table. Returns $true when there are no findings, $false when there are
    findings or when PSScriptAnalyzer could not run.

.PARAMETER Path
    The folder to analyze.

.PARAMETER SettingsPath
    The PSScriptAnalyzer settings file.

.EXAMPLE
    Invoke-AnalyzeTask -Path . -SettingsPath ./PSScriptAnalyzerSettings.psd1
#>
function Invoke-AnalyzeTask {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
        [string]$Path,

        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$SettingsPath
    )

    try {
        Import-Module -Name PSScriptAnalyzer -ErrorAction Stop
    } catch {
        Write-Error "PSScriptAnalyzer is not available: $($_.Exception.Message) Install it with: Install-PSResource -Name PSScriptAnalyzer -Scope CurrentUser"
        return $false
    }

    try {
        $findings = @(Invoke-ScriptAnalyzer -Path $Path -Recurse -Settings $SettingsPath -ErrorAction Stop)
    } catch {
        Write-Error "PSScriptAnalyzer stopped with an error: $($_.Exception.Message) Run the task again; if it keeps failing, run Invoke-ScriptAnalyzer on single files to find the cause."
        return $false
    }

    if ($findings.Count -gt 0) {
        $findings | Format-Table -Property ScriptName, Line, Severity, RuleName, Message -AutoSize -Wrap | Out-Host
        return $false
    }

    return $true
}

<#
.SYNOPSIS
    Runs the Pester tests in a folder and reports whether they all passed.

.DESCRIPTION
    Imports Pester 5 and runs every *.Tests.ps1 file under Path. Returns $true when all tests
    passed, $false when a test failed or Pester could not run. When the folder has no test files,
    it shows a warning and returns $true.

.PARAMETER Path
    The folder with the test files.

.EXAMPLE
    Invoke-PesterTask -Path ./tests/Unit
#>
function Invoke-PesterTask {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    $testFileCount = 0
    if (Test-Path -LiteralPath $Path -PathType Container) {
        $testFileCount = @(Get-ChildItem -LiteralPath $Path -Filter '*.Tests.ps1' -File -Recurse).Count
    }
    if ($testFileCount -eq 0) {
        Write-Warning "No test files (*.Tests.ps1) found in '$Path'; nothing to run."
        return $true
    }

    try {
        Import-Module -Name Pester -MinimumVersion 5.0 -MaximumVersion 5.99.99 -ErrorAction Stop
    } catch {
        Write-Error "Pester 5 is not available: $($_.Exception.Message) Install it with: Install-PSResource -Name Pester -Version '[5.0,6.0)' -Scope CurrentUser"
        return $false
    }

    # Adapted from [R11], see docs/REFERENCES.md
    $configuration = New-PesterConfiguration
    $configuration.Run.Path = $Path
    $configuration.Run.PassThru = $true
    $configuration.Output.Verbosity = 'Normal'

    try {
        $result = Invoke-Pester -Configuration $configuration -ErrorAction Stop
    } catch {
        Write-Error "Pester stopped with an error: $($_.Exception.Message)"
        return $false
    }

    return $result.Result -eq 'Passed'
}

# 'All' means every task. Tasks always run in this order, whatever order they were given in.
$taskOrder = @('Analyze', 'Test', 'Test-Integration')
if ($Task -contains 'All') {
    $selectedTasks = $taskOrder
} else {
    $selectedTasks = @($taskOrder | Where-Object { $Task -contains $_ })
}

$results = [ordered]@{}
foreach ($taskName in $selectedTasks) {
    Write-Output "--- $taskName ---"
    switch ($taskName) {
        'Analyze' {
            $settingsPath = Join-Path -Path $PSScriptRoot -ChildPath 'PSScriptAnalyzerSettings.psd1'
            $results[$taskName] = Invoke-AnalyzeTask -Path $PSScriptRoot -SettingsPath $settingsPath
        }
        'Test' {
            $results[$taskName] = Invoke-PesterTask -Path (Join-Path -Path $PSScriptRoot -ChildPath 'tests/Unit')
        }
        'Test-Integration' {
            $results[$taskName] = Invoke-PesterTask -Path (Join-Path -Path $PSScriptRoot -ChildPath 'tests/Integration')
        }
    }
}

Write-Output '--- Summary ---'
foreach ($taskName in $results.Keys) {
    $status = if ($results[$taskName]) { 'passed' } else { 'FAILED' }
    Write-Output ('{0,-17} {1}' -f $taskName, $status)
}

if ($results.Values -contains $false) {
    exit 1
}
exit 0
