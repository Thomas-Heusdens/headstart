<#
.SYNOPSIS
    Writes the findings of a run to a CSV file.
.DESCRIPTION
    Writes <ReportPath>/HeadStart-<run start as yyyyMMdd-HHmmss>.csv: a header and one line per
    finding, with the fields of ConvertTo-HeadStartFindingRow, in the order of the run result.
    The folder is created when it does not exist. Without findings, the file holds only the
    header. The file lists findings only: a host that could not be scanned is not in it.

    Every field is between double quotes, and the file is UTF-8 without a byte order mark. A
    field that starts with a character that a spreadsheet reads as the start of a formula, such
    as =, gets a single quote in front of it, so it is shown as text and never run.

    The lines first go to a temporary file, which gets its final name once it is complete, so an
    incomplete file is never left behind as a report. When the file cannot be written, the
    function writes an error and returns nothing.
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

    # Resolves a relative path from the current PowerShell location, like LogPath.
    $folder = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($ReportPath)
    $fileName = 'HeadStart-{0}.csv' -f $RunResult.Start.ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture)
    $file = Join-Path -Path $folder -ChildPath $fileName
    $temporaryFile = '{0}.{1}.tmp' -f $file, [guid]::NewGuid().ToString('N')

    # The first characters that can start a formula: = + - @, tab, line breaks, and the
    # full-width forms of = + - @.
    $formulaStart = '\A[=+\-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]'
    $csvFormat = @{ Delimiter = $Delimiter; UseQuotes = 'Always' }

    try {
        $null = New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop

        if ($RunResult.Findings.Count -gt 0) {
            $RunResult.Findings | ConvertTo-HeadStartFindingRow | ForEach-Object {
                foreach ($property in $_.PSObject.Properties) {
                    if ($property.Value -match $formulaStart) {
                        $property.Value = "'" + $property.Value
                    }
                }
                $_
            } | Export-Csv -LiteralPath $temporaryFile @csvFormat -Encoding utf8NoBOM -ErrorAction Stop
        } else {
            # Without a row, Export-Csv writes no header. The header comes from the row of an
            # example finding, so the field names are defined in one place.
            $exampleHost = New-HeadStartHost -Address 'example.test' -Port 22 -User 'example'
            $examplePackage = New-HeadStartPackage -TargetHost $exampleHost -Name 'example' -Version '1' -SourceName 'example' -SourceVersion '1'
            New-HeadStartFinding -Package $examplePackage -Status 'NotAssessed' -Explanation 'Example.' |
                ConvertTo-HeadStartFindingRow | ConvertTo-Csv @csvFormat | Select-Object -First 1 |
                Set-Content -LiteralPath $temporaryFile -Encoding utf8NoBOM -ErrorAction Stop
        }

        Move-Item -LiteralPath $temporaryFile -Destination $file -Force -ErrorAction Stop
        Write-Verbose "Wrote $($RunResult.Findings.Count) finding(s) to '$file'."
        Get-Item -LiteralPath $file -ErrorAction Stop
    } catch {
        $message = $_.Exception.Message
        if (Test-Path -LiteralPath $temporaryFile -PathType Leaf) {
            Remove-Item -LiteralPath $temporaryFile -Force -ErrorAction SilentlyContinue
        }
        $writeError = @{
            Message      = "HeadStart could not write the CSV report '$file': $message Check that ReportPath is a folder you may write to, that the disk is not full and that the file is not open in another program."
            Category     = 'WriteError'
            ErrorId      = 'HeadStartReportWriteFailed'
            TargetObject = $file
        }
        Write-Error @writeError
    }
}
