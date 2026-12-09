# Tests for Get-HeadStartNvdAccess: the NVD API key from the secret vault and the gap between NVD requests.
# Get-Secret is always mocked: the tests never read a real vault. Where SecretManagement is not
# installed, an empty stand-in for Get-Secret is defined so it can be mocked.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $script:definedStandIn = $false
    if (-not (Get-Command -Name 'Get-Secret' -ErrorAction SilentlyContinue)) {
        <#
        .SYNOPSIS
            Test stand-in for Get-Secret where SecretManagement is not installed; always mocked.
        .PARAMETER Name
            The secret name.
        .PARAMETER Vault
            The vault name.
        .PARAMETER AsPlainText
            Return text instead of a SecureString.
        .EXAMPLE
            Get-Secret -Name 'x'
        #>
        function global:Get-Secret {
            [CmdletBinding()]
            param([string]$Name, [string]$Vault, [switch]$AsPlainText)
            throw "The Get-Secret stand-in was called for '$Name' (vault '$Vault', AsPlainText $AsPlainText): every test must mock it."
        }
        $script:definedStandIn = $true
    }
}

AfterAll {
    if ($script:definedStandIn) {
        Remove-Item -Path 'Function:\Get-Secret' -ErrorAction SilentlyContinue
    }
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartNvdAccess' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartNvdAccess inside the module and returns all streams.
        .EXAMPLE
            Invoke-Access
        #>
        function script:Invoke-Access {
            InModuleScope HeadStart {
                Get-HeadStartNvdAccess -SecretName 'HeadStart-NvdApiKey' -IntervalMilliseconds 6000 -ApiKeyIntervalMilliseconds 600 -Verbose *>&1
            }
        }

        <#
        .SYNOPSIS
            Test helper: splits the output of Invoke-Access into result, warnings and the rest.
        .PARAMETER Output
            The output of Invoke-Access.
        .EXAMPLE
            $split = Split-Output (Invoke-Access)
        #>
        function script:Split-Output {
            param([object[]]$Output)
            $records = [System.Management.Automation.WarningRecord], [System.Management.Automation.VerboseRecord], [System.Management.Automation.ErrorRecord], [System.Management.Automation.InformationRecord], [System.Management.Automation.DebugRecord]
            @{
                Result   = @($Output | Where-Object { $item = $_; -not ($records | Where-Object { $item -is $_ }) })
                Warnings = @($Output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
                Errors   = @($Output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
            }
        }

        $script:slower = 'HeadStart goes on without a key, at one NVD request every 6000 ms instead of every 600 ms.'
    }

    BeforeEach {
        Mock -ModuleName HeadStart Get-Secret { [System.Net.NetworkCredential]::new('', 'test-nvd-key-value').SecurePassword }
    }

    Context 'with a key in the vault' {
        It 'returns the key as a SecureString and the faster gap' {
            $split = Split-Output (Invoke-Access)

            $split.Warnings | Should -BeNullOrEmpty
            $split.Errors | Should -BeNullOrEmpty
            $split.Result.Count | Should -Be 1
            $access = $split.Result[0]
            $access | Should -BeOfType [hashtable]
            @($access.Keys | Sort-Object) -join ',' | Should -Be 'ApiKey,MinimumIntervalMilliseconds'
            $access.ApiKey | Should -BeOfType [securestring]
            [System.Net.NetworkCredential]::new('', $access.ApiKey).Password | Should -BeExactly 'test-nvd-key-value'
            $access.MinimumIntervalMilliseconds | Should -Be 600
        }

        It 'asks for the secret by name only, in any vault, never as plain text, and silences the warnings of Get-Secret' {
            $null = Invoke-Access

            Should -Invoke -ModuleName HeadStart Get-Secret -Times 1 -Exactly -ParameterFilter {
                $Name -eq 'HeadStart-NvdApiKey' -and [string]::IsNullOrEmpty($Vault) -and -not $AsPlainText -and
                $ErrorAction -eq 'Stop' -and $WarningAction -eq 'SilentlyContinue'
            }
        }

        It 'says in a verbose message which secret it used' {
            $output = Invoke-Access

            @($output | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] } | ForEach-Object { $_.Message }) |
                Should -Contain "Using the NVD API key from secret 'HeadStart-NvdApiKey': one NVD request every 600 ms."
        }

        It 'never puts the key in any output stream' {
            $output = Invoke-Access

            ($output | Where-Object { $_ -isnot [hashtable] } | Out-String) | Should -Not -BeLike '*test-nvd-key-value*'
        }
    }

    Context 'without a usable key' {
        It 'warns once and returns no key and the slower gap when <Name>' -ForEach @(
            @{
                Name    = 'SecretManagement is not installed'
                Setup   = { Mock -ModuleName HeadStart Get-Command { $null } -ParameterFilter { $Name -eq 'Get-Secret' } }
                Warning = "No NVD API key: the module Microsoft.PowerShell.SecretManagement is not installed. To use a key, install Microsoft.PowerShell.SecretManagement and a vault such as Microsoft.PowerShell.SecretStore, then store the key with: Set-Secret -Name 'HeadStart-NvdApiKey'."
            }
            @{
                Name    = 'the secret does not exist'
                Setup   = { Mock -ModuleName HeadStart Get-Secret { throw [System.Management.Automation.ItemNotFoundException]::new('The secret HeadStart-NvdApiKey was not found.') } }
                Warning = "No NVD API key: there is no secret 'HeadStart-NvdApiKey' in a registered vault. Store the key with: Set-Secret -Name 'HeadStart-NvdApiKey'."
            }
            @{
                Name    = 'the vault is locked'
                Setup   = { Mock -ModuleName HeadStart Get-Secret { throw [System.InvalidOperationException]::new('A valid password is required to access the Microsoft.PowerShell.SecretStore vault.') } }
                Warning = "No NVD API key: secret 'HeadStart-NvdApiKey' could not be read: A valid password is required to access the Microsoft.PowerShell.SecretStore vault. Unlock the vault before the run, for example with Unlock-SecretStore."
            }
            @{
                Name    = 'the secret is not text'
                Setup   = { Mock -ModuleName HeadStart Get-Secret { [pscredential]::new('user', ([System.Net.NetworkCredential]::new('', 'test-nvd-key-value').SecurePassword)) } }
                Warning = "No NVD API key: secret 'HeadStart-NvdApiKey' is not text. Store the key as text with: Set-Secret -Name 'HeadStart-NvdApiKey'."
            }
            @{
                Name    = 'the secret is empty'
                Setup   = { Mock -ModuleName HeadStart Get-Secret { [securestring]::new() } }
                Warning = "No NVD API key: secret 'HeadStart-NvdApiKey' is empty. Store the key with: Set-Secret -Name 'HeadStart-NvdApiKey'."
            }
            @{
                Name    = 'Get-Secret returns nothing'
                Setup   = { Mock -ModuleName HeadStart Get-Secret { } }
                Warning = "No NVD API key: secret 'HeadStart-NvdApiKey' is empty. Store the key with: Set-Secret -Name 'HeadStart-NvdApiKey'."
            }
        ) {
            . $Setup

            $split = Split-Output (Invoke-Access)

            $split.Errors | Should -BeNullOrEmpty
            $split.Warnings.Count | Should -Be 1
            $split.Warnings[0] | Should -Be "$Warning $script:slower"
            $split.Result.Count | Should -Be 1
            $split.Result[0].ApiKey | Should -BeNullOrEmpty
            $split.Result[0].MinimumIntervalMilliseconds | Should -Be 6000
        }

        It 'does not call Get-Secret when SecretManagement is not installed' {
            Mock -ModuleName HeadStart Get-Command { $null } -ParameterFilter { $Name -eq 'Get-Secret' }

            $null = Invoke-Access

            Should -Invoke -ModuleName HeadStart Get-Secret -Times 0 -Exactly
        }

        It 'never puts the value of a secret of the wrong type in the warning' {
            Mock -ModuleName HeadStart Get-Secret { 'test-nvd-key-value' }

            $split = Split-Output (Invoke-Access)

            $split.Warnings[0] | Should -Not -BeLike '*test-nvd-key-value*'
            $split.Warnings[0] | Should -BeLike "*secret 'HeadStart-NvdApiKey' is not text*"
        }
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an empty secret name'; Parameter = 'SecretName'; Value = '' }
        @{ Name = 'a gap of 99 ms'; Parameter = 'IntervalMilliseconds'; Value = 99 }
        @{ Name = 'a gap of 60001 ms'; Parameter = 'IntervalMilliseconds'; Value = 60001 }
        @{ Name = 'a key gap of 99 ms'; Parameter = 'ApiKeyIntervalMilliseconds'; Value = 99 }
        @{ Name = 'a key gap of 60001 ms'; Parameter = 'ApiKeyIntervalMilliseconds'; Value = 60001 }
    ) {
        {
            InModuleScope HeadStart -Parameters @{ Parameter = $Parameter; Value = $Value } {
                param($Parameter, $Value)
                $parameters = @{ SecretName = 'HeadStart-NvdApiKey'; IntervalMilliseconds = 6000; ApiKeyIntervalMilliseconds = 600 }
                $parameters[$Parameter] = $Value
                Get-HeadStartNvdAccess @parameters
            }
        } | Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Parameter'*"
    }
}
