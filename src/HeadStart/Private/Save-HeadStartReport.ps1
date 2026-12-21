<#
.SYNOPSIS
    Writes the text of one report to its file and returns the file.
.DESCRIPTION
    Writes <ReportPath>/HeadStart-<run start as yyyyMMdd-HHmmss>.<Extension>, so every format of
    one run has the same name. The folder is created when it does not exist. The file is UTF-8
    without a byte order mark and holds exactly the given text.

    The text first goes to a temporary file, which gets its final name once it is complete, so an
    incomplete file is never left behind as a report. When the file cannot be written, the
    function writes an error and returns nothing.
.PARAMETER Content
    The complete text of the report.
.PARAMETER ReportPath
    The report folder, absolute or relative to the current location: the ReportPath setting.
.PARAMETER RunStart
    When the run started. It names the file.
.PARAMETER Extension
    The file extension without a point: lowercase letters and digits, such as csv or html.
.EXAMPLE
    Save-HeadStartReport -Content $text -ReportPath 'reports' -RunStart $result.Start -Extension 'csv'

    Writes a file such as reports/HeadStart-20261221-101530.csv and returns it.
#>
function Save-HeadStartReport {
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Content,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ReportPath,

        [Parameter(Mandatory)]
        [DateTimeOffset]$RunStart,

        [Parameter(Mandatory)]
        [ValidateScript({ $_ -cmatch '\A[a-z0-9]+\z' }, ErrorMessage = "'{0}' is not a file extension: use lowercase letters and digits, without a point.")]
        [string]$Extension
    )

    # Resolves a relative path from the current PowerShell location, like LogPath.
    $folder = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($ReportPath)
    $fileName = 'HeadStart-{0}.{1}' -f $RunStart.ToString('yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture), $Extension
    $file = Join-Path -Path $folder -ChildPath $fileName
    $temporaryFile = '{0}.{1}.tmp' -f $file, [guid]::NewGuid().ToString('N')

    try {
        $null = New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop
        Set-Content -LiteralPath $temporaryFile -Value $Content -NoNewline -Encoding utf8NoBOM -ErrorAction Stop
        Move-Item -LiteralPath $temporaryFile -Destination $file -Force -ErrorAction Stop
        Write-Verbose "Wrote the report '$file'."
        Get-Item -LiteralPath $file -ErrorAction Stop
    } catch {
        $message = $_.Exception.Message
        if (Test-Path -LiteralPath $temporaryFile -PathType Leaf) {
            Remove-Item -LiteralPath $temporaryFile -Force -ErrorAction SilentlyContinue
        }
        $writeError = @{
            Message      = "HeadStart could not write the report '$file': $message Check that ReportPath is a folder you may write to, that the disk is not full and that the file is not open in another program."
            Category     = 'WriteError'
            ErrorId      = 'HeadStartReportWriteFailed'
            TargetObject = $file
        }
        Write-Error @writeError
    }
}
