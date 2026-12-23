<#
.SYNOPSIS
    Reads one secret from a vault, without ever asking a question.
.DESCRIPTION
    Runs Get-Secret of Microsoft.PowerShell.SecretManagement by secret name only, so any
    registered vault can hold the secret.

    A vault such as SecretStore asks for its password when it is locked, and a run without a user
    would wait for the answer forever. Get-Secret therefore runs in its own runspace without a
    host: there is no screen and no keyboard, so a question is an error at once. The runspace is
    in the same process, so a vault that the user unlocked in this PowerShell window is unlocked
    here too.

    An error of the vault is thrown with its own exception, so the caller can tell a missing
    secret from a locked vault. Warnings of the vault are not shown. Get-Secret must exist: the
    caller checks that SecretManagement is installed.
.PARAMETER Name
    The name of the secret.
.EXAMPLE
    Get-HeadStartSecret -Name 'HeadStart-NvdApiKey'

    Returns the secret as a SecureString, or throws an error when the vault is locked.
#>
function Get-HeadStartSecret {
    [CmdletBinding()]
    [OutputType([securestring])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    # The new runspace loads the same module as this one.
    $modulePath = (Get-Command -Name 'Get-Secret' -ErrorAction Stop).Module.Path

    # A fixed script: the name goes in as a parameter, never as part of the text. An error comes
    # back as data, because an exception out of another runspace is wrapped in other exceptions.
    $script = {
        param ($ModulePath, $Name)
        try {
            Import-Module -Name $ModulePath -ErrorAction Stop
            Get-Secret -Name $Name -ErrorAction Stop -WarningAction SilentlyContinue
        } catch {
            $_
        }
    }

    $runspace = [runspacefactory]::CreateRunspace()
    $shell = [powershell]::Create($runspace)
    try {
        $runspace.Open()
        $output = $shell.AddScript($script).AddParameter('ModulePath', $modulePath).AddParameter('Name', $Name).Invoke()
    } finally {
        $shell.Dispose()
        $runspace.Dispose()
    }

    foreach ($item in $output) {
        if ($item -is [System.Management.Automation.ErrorRecord]) {
            throw $item.Exception
        }
        $item
    }
}
