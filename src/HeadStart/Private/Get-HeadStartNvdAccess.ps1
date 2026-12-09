<#
.SYNOPSIS
    Returns the NVD API key from the secret vault and the gap to keep between NVD requests.
.DESCRIPTION
    Reads the NVD API key with Get-Secret from Microsoft.PowerShell.SecretManagement, by secret
    name only, so any registered vault can hold it. The key stays a SecureString: it is turned
    into text only where the request header is built.

    With a key, NVD allows more requests, so the gap is ApiKeyIntervalMilliseconds. Without a
    usable key the run goes on at IntervalMilliseconds, with one warning that says why and what
    to do: SecretManagement is not installed, the secret does not exist, the vault cannot be
    read (for example because it is locked), or the secret is empty or not text.

    HeadStart never asks for, reads or stores the vault password. A locked vault is unlocked by
    the user before the run. The key never appears in a warning, an error, a verbose message or
    the log.

    The result is a hashtable with ApiKey (a SecureString, or $null) and
    MinimumIntervalMilliseconds.
.PARAMETER SecretName
    The name of the secret that holds the key: the NvdApiKeySecretName setting.
.PARAMETER IntervalMilliseconds
    The gap between NVD requests without a key, 100 to 60000: the NvdIntervalMilliseconds setting.
.PARAMETER ApiKeyIntervalMilliseconds
    The gap between NVD requests with a key, 100 to 60000: the NvdApiKeyIntervalMilliseconds setting.
.EXAMPLE
    Get-HeadStartNvdAccess -SecretName 'HeadStart-NvdApiKey' -IntervalMilliseconds 6000 -ApiKeyIntervalMilliseconds 600

    Returns @{ ApiKey = <SecureString>; MinimumIntervalMilliseconds = 600 } when the secret exists.
#>
function Get-HeadStartNvdAccess {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SecretName,

        [Parameter(Mandatory)]
        [ValidateRange(100, 60000)]
        [int]$IntervalMilliseconds,

        [Parameter(Mandatory)]
        [ValidateRange(100, 60000)]
        [int]$ApiKeyIntervalMilliseconds
    )

    $storeKey = "Set-Secret -Name '$SecretName'"
    $reason = $null
    $secret = $null

    if (-not (Get-Command -Name 'Get-Secret' -ErrorAction SilentlyContinue)) {
        $reason = "the module Microsoft.PowerShell.SecretManagement is not installed. To use a key, install Microsoft.PowerShell.SecretManagement and a vault such as Microsoft.PowerShell.SecretStore, then store the key with: $storeKey."
    } else {
        try {
            # By name only, so any registered vault can hold it. Its own warnings (such as "no
            # vault registered") are silenced: the one warning below says what to do.
            $secret = Get-Secret -Name $SecretName -ErrorAction Stop -WarningAction SilentlyContinue
        } catch {
            if ($_.Exception -is [System.Management.Automation.ItemNotFoundException]) {
                $reason = "there is no secret '$SecretName' in a registered vault. Store the key with: $storeKey."
            } else {
                $reason = "secret '$SecretName' could not be read: $($_.Exception.Message) Unlock the vault before the run, for example with Unlock-SecretStore."
            }
        }

        if ($null -eq $reason) {
            # The value itself is never put in a message.
            if ($null -eq $secret -or ($secret -is [securestring] -and $secret.Length -eq 0)) {
                $reason = "secret '$SecretName' is empty. Store the key with: $storeKey."
            } elseif ($secret -isnot [securestring]) {
                $reason = "secret '$SecretName' is not text. Store the key as text with: $storeKey."
            }
        }
    }

    if ($null -ne $reason) {
        Write-Warning "No NVD API key: $reason HeadStart goes on without a key, at one NVD request every $IntervalMilliseconds ms instead of every $ApiKeyIntervalMilliseconds ms."
        return @{ ApiKey = $null; MinimumIntervalMilliseconds = $IntervalMilliseconds }
    }

    Write-Verbose "Using the NVD API key from secret '$SecretName': one NVD request every $ApiKeyIntervalMilliseconds ms."
    @{ ApiKey = $secret; MinimumIntervalMilliseconds = $ApiKeyIntervalMilliseconds }
}
