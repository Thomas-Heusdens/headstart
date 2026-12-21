<#
.SYNOPSIS
    Writes the HTML report of a run.
.DESCRIPTION
    Writes <ReportPath>/HeadStart-<run start as yyyyMMdd-HHmmss>.html with Save-HeadStartReport:
    one page with the summary, the action list and all findings, each made by its own function.
    MaxFindings limits only the table with all findings, so a browser can open the page quickly;
    the summary and the action list always cover every finding.

    The page is one file that opens offline: its style is inside it, and it uses no script, font
    or image. Its Content-Security-Policy tells the browser to load and run nothing except that
    style. The three functions encode all text from outside HeadStart; the policy is a second
    protection.

    The same run result always gives exactly the same file. When the file cannot be written, the
    result is an error and no file.
.PARAMETER RunResult
    The HeadStart.RunResult object of the run.
.PARAMETER ReportPath
    The report folder, absolute or relative to the current location: the ReportPath setting.
.PARAMETER MaxFindings
    The most rows in the table with all findings, 1 to 100000: the HtmlMaxFindings setting.
.EXAMPLE
    Export-HeadStartHtmlReport -RunResult $result -ReportPath 'reports' -MaxFindings 10000

    Writes a file such as reports/HeadStart-20261221-101530.html and returns it.
#>
function Export-HeadStartHtmlReport {
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.RunResult')]
        [PSCustomObject]$RunResult,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ReportPath,

        [Parameter(Mandatory)]
        [ValidateRange(1, 100000)]
        [int]$MaxFindings
    )

    $style = @'
:root { color-scheme: light; }
body { margin: 0 auto; padding: 1.5rem; max-width: 72rem; color: #1c2430; background: #fff; font: 1rem/1.5 system-ui, sans-serif; }
h1 { margin: 0; font-size: 1.75rem; }
h2 { margin: 2.5rem 0 0.75rem; padding-bottom: 0.25rem; border-bottom: 2px solid #1c2430; font-size: 1.35rem; }
h3 { margin: 1.75rem 0 0.5rem; font-size: 1.1rem; }
h4 { margin: 0 0 0.25rem; font-size: 1rem; }
p { margin: 0.25rem 0; }
nav a { margin-right: 1.25rem; color: #0b5cad; }
dl { display: grid; grid-template-columns: repeat(auto-fill, minmax(15rem, 1fr)); gap: 0.75rem; margin: 1.25rem 0; }
dl div { display: flex; flex-direction: column-reverse; justify-content: flex-end; padding: 0.75rem 1rem; border: 1px solid #d3d9e0; border-radius: 0.375rem; }
dt { color: #505b69; font-size: 0.875rem; }
dd { margin: 0; font-size: 1.35rem; font-weight: 600; }
table { border-collapse: collapse; font-size: 0.875rem; }
section > table { display: block; overflow-x: auto; }
th, td { padding: 0.375rem 0.75rem; border-bottom: 1px solid #d3d9e0; text-align: left; vertical-align: top; }
th { background: #eef1f5; }
ol { padding-left: 1.75rem; }
li { margin-bottom: 1rem; padding-bottom: 1rem; border-bottom: 1px solid #d3d9e0; overflow-wrap: anywhere; }
summary { color: #0b5cad; cursor: pointer; }
.scroll { max-height: 80vh; overflow: auto; border: 1px solid #d3d9e0; }
.scroll th { position: sticky; top: 0; }
.scroll td { white-space: nowrap; }
.scroll td:last-child { min-width: 28rem; white-space: normal; }
@media print { nav { display: none; } .scroll { max-height: none; overflow: visible; } .scroll td { white-space: normal; overflow-wrap: anywhere; } }
'@

    $title = "HeadStart report $($RunResult.Start.ToString("yyyy-MM-dd HH:mm '(UTC'zzz')'", [cultureinfo]::InvariantCulture))"

    # Every tag is closed, also the ones that HTML allows to stay open, so the page can be read
    # as XML too.
    $lines = @(
        '<!DOCTYPE html>'
        '<html lang="en">'
        '<head>'
        '<meta charset="utf-8" />'
        '<meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''" />'
        '<meta name="viewport" content="width=device-width, initial-scale=1" />'
        "<title>$title</title>"
        '<style>'
        $style
        '</style>'
        '</head>'
        '<body>'
        '<header>'
        '<h1>HeadStart report</h1>'
        '<nav><a href="#summary">Summary</a><a href="#actions">Action list</a><a href="#findings">All findings</a></nav>'
        '</header>'
        '<main>'
        ConvertTo-HeadStartHtmlSummary -RunResult $RunResult
        ConvertTo-HeadStartHtmlActionList -Action $RunResult.Actions
        ConvertTo-HeadStartHtmlFindingList -Finding $RunResult.Findings -MaxFindings $MaxFindings
        '</main>'
        '</body>'
        '</html>'
    )

    $content = ($lines -join "`n") + "`n"
    Save-HeadStartReport -Content $content -ReportPath $ReportPath -RunStart $RunResult.Start -Extension 'html'
}
