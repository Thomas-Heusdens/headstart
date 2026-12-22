<#
.SYNOPSIS
    Creates a folder for output files and checks that files can be written in it.
.DESCRIPTION
    Creates the folder when it does not exist, then writes a small file in it and removes that
    file again. Only writing a file shows for certain that it is allowed.

    A run can take many minutes, so it checks its folders before the first host. When a file
    cannot be written, the function throws an error that names the folder and the setting.
.PARAMETER Path
    The folder, absolute or relative to the current location.
.PARAMETER SettingName
    The name of the setting that holds the folder, for the error message.
.EXAMPLE
    Initialize-HeadStartFolder -Path $config.ReportPath -SettingName 'ReportPath'

    Creates the report folder, or throws an error that says why it cannot be used.
#>
function Initialize-HeadStartFolder {
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SettingName
    )

    $folder = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path)
    $testFile = Join-Path -Path $folder -ChildPath "HeadStart-$([guid]::NewGuid().ToString('N')).tmp"

    try {
        $null = New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop
        Set-Content -LiteralPath $testFile -Value 'HeadStart checks that it can write here.' -Encoding utf8NoBOM -ErrorAction Stop
        Remove-Item -LiteralPath $testFile -Force -ErrorAction Stop
    } catch {
        throw "HeadStart cannot write to the folder '$folder' of the setting ${SettingName}: $($_.Exception.Message) Choose another folder for $SettingName, or make sure that you may write to this one."
    }
}
