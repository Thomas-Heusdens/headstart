<#
.SYNOPSIS
    Writes the findings of a run to a CSV file.
.DESCRIPTION
    Writes <ReportPath>/HeadStart-<run start as yyyyMMdd-HHmmss>.csv with Save-HeadStartReport: a
    header and one line per finding, with the fields of ConvertTo-HeadStartFindingRow, in the
    order of the run result. Without findings, the file holds only the header. The file lists
    findings only: a host that could not be scanned is not in it.

    Every field is between double quotes. A field that starts with a character that a spreadsheet
    reads as the start of a formula, such as =, gets a single quote in front of it, so it is shown
    as text and never run.

    When the file cannot be written, the result is an error and no file.
.PARAMETER RunResult
    The HeadStart.RunResult object of the run.
.PARAMETER ReportPath
    The report folder, absolute or relative to the current location: the ReportPath setting.
.PARAMETER Delimiter
    The character between the fields, a comma or a semicolon: the CsvDelimiter setting.
.EXAMPLE
    Export-HeadStartCsvReport -RunResult $result -ReportPath 'reports' -Delimiter ';'

    Writes a file such as reports/HeadStart-20261221-101530.csv and returns it.
#>
function Export-HeadStartCsvReport {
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

        [ValidateSet(',', ';')]
        [string]$Delimiter = ','
    )

    # The first characters that can start a formula: = + - @, tab, line breaks, and the
    # full-width forms of = + - @.
    $formulaStart = '\A[=+\-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]'
    $csvFormat = @{ Delimiter = $Delimiter; UseQuotes = 'Always' }

    if ($RunResult.Findings.Count -gt 0) {
        $lines = $RunResult.Findings | ConvertTo-HeadStartFindingRow | ForEach-Object {
            foreach ($property in $_.PSObject.Properties) {
                if ($property.Value -match $formulaStart) {
                    $property.Value = "'" + $property.Value
                }
            }
            $_
        } | ConvertTo-Csv @csvFormat
    } else {
        # Without a row there is no header. The header comes from the row of an example finding,
        # so the field names are defined in one place.
        $exampleHost = New-HeadStartHost -Address 'example.test' -Port 22 -User 'example'
        $examplePackage = New-HeadStartPackage -TargetHost $exampleHost -Name 'example' -Version '1' -SourceName 'example' -SourceVersion '1'
        $lines = New-HeadStartFinding -Package $examplePackage -Status 'NotAssessed' -Explanation 'Example.' |
            ConvertTo-HeadStartFindingRow | ConvertTo-Csv @csvFormat | Select-Object -First 1
    }

    # The same line break on every system, also after the last line.
    $content = ($lines -join "`r`n") + "`r`n"
    Save-HeadStartReport -Content $content -ReportPath $ReportPath -RunStart $RunResult.Start -Extension 'csv'
}
