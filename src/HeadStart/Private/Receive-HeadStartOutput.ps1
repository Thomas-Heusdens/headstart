<#
.SYNOPSIS
    Writes the warnings and errors of a step to the log and passes everything on.
.DESCRIPTION
    Stands at the end of a step whose warnings and errors are merged into its output with 2>&1
    and 3>&1. Each warning and each error is written to the log of the run and then sent on to
    its own stream, so the user still sees it. All other objects are passed on as they are.

    The steps themselves do not know the log: they only write normal warnings and errors.
.PARAMETER InputObject
    The output of the step, with its warnings and errors. Accepts pipeline input.
.PARAMETER LogPath
    Folder for the log files: the LogPath setting.
.PARAMETER RunStart
    When the run started. It names the log file.
.PARAMETER MinimumLevel
    Lowest level written to the log file: the LogLevel setting.
.EXAMPLE
    $log = @{ LogPath = 'logs'; RunStart = $start; MinimumLevel = 'Info' }
    $enriched = Invoke-HeadStartEnrichment -Finding $findings -Config $config 2>&1 3>&1 | Receive-HeadStartOutput @log

    Scores the findings; a warning about a data source is shown and is also in the log.
#>
function Receive-HeadStartOutput {
    [CmdletBinding()]
    [OutputType([object])]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidateNotNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$LogPath,

        [Parameter(Mandatory)]
        [DateTimeOffset]$RunStart,

        [Parameter(Mandatory)]
        [ValidateSet('Error', 'Warning', 'Info', 'Verbose')]
        [string]$MinimumLevel
    )

    begin {
        $log = @{ LogPath = $LogPath; RunStart = $RunStart; MinimumLevel = $MinimumLevel }
    }

    process {
        if ($InputObject -is [System.Management.Automation.WarningRecord]) {
            Write-HeadStartLog @log -Level Warning -Message $InputObject.Message
            Write-Warning -Message $InputObject.Message
        } elseif ($InputObject -is [System.Management.Automation.ErrorRecord]) {
            Write-HeadStartLog @log -Level Error -Message $InputObject.Exception.Message
            # The error itself, with its own error ID and place, not a new one.
            $PSCmdlet.WriteError($InputObject)
        } else {
            $InputObject
        }
    }
}
