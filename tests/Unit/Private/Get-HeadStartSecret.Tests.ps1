# Tests for Get-HeadStartSecret: reads one secret without ever asking a question.
# The function runs Get-Secret in its own runspace, which a Pester mock cannot reach. The tests
# therefore load a stand-in module with its own Get-Secret from TestDrive; no real vault is read.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    # What the stand-in does depends on the name of the secret.
    $standInPath = Join-Path -Path $TestDrive -ChildPath 'HeadStartTestVault.psm1'
    Set-Content -LiteralPath $standInPath -Value @'
function Get-Secret {
    [CmdletBinding()]
    param([string]$Name, [string]$Vault, [switch]$AsPlainText)
    switch ($Name) {
        'good' { [System.Net.NetworkCredential]::new('', 'test-secret-value').SecurePassword }
        'locked' { Read-Host -Prompt 'Enter password' -AsSecureString }
        'missing' { Write-Error -Exception ([System.Management.Automation.ItemNotFoundException]::new('The secret missing was not found.')) }
        'broken' { throw [System.InvalidOperationException]::new('The vault is broken.') }
        'warning' { Write-Warning 'A warning of the vault.'; [System.Net.NetworkCredential]::new('', 'test-secret-value').SecurePassword }
        'parameters' { "Name=$Name; Vault=$Vault; AsPlainText=$AsPlainText" }
        'nothing' { }
        default { "Name=$Name" }
    }
}
'@
    Import-Module -Name $standInPath -Force -Global -ErrorAction Stop

    <#
    .SYNOPSIS
        Test helper: runs Get-HeadStartSecret inside the module and returns all streams.
    .PARAMETER Name
        The name of the secret.
    .EXAMPLE
        Read-TestSecret -Name 'good'
    #>
    function script:Read-TestSecret {
        param([string]$Name)
        InModuleScope HeadStart -Parameters @{ Name = $Name } {
            param($Name)
            Get-HeadStartSecret -Name $Name -Verbose *>&1
        }
    }
}

AfterAll {
    Remove-Module -Name HeadStartTestVault -ErrorAction SilentlyContinue
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartSecret' {
    It 'returns the secret as a SecureString and writes nothing else' {
        $output = @(Read-TestSecret -Name 'good')

        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType [securestring]
        [System.Net.NetworkCredential]::new('', $output[0]).Password | Should -BeExactly 'test-secret-value'
    }

    It 'gives an error at once instead of waiting for an answer when the vault asks for a password' {
        { Read-TestSecret -Name 'locked' } | Should -Throw -ExpectedMessage '*does not support user interaction*'
    }

    It 'passes on the exception of the vault when <Name>' -ForEach @(
        @{ Name = 'the secret does not exist'; Secret = 'missing'; Type = [System.Management.Automation.ItemNotFoundException]; Message = 'The secret missing was not found.' }
        @{ Name = 'the vault fails'; Secret = 'broken'; Type = [System.InvalidOperationException]; Message = 'The vault is broken.' }
    ) {
        { Read-TestSecret -Name $Secret } | Should -Throw -ExceptionType $Type -ExpectedMessage $Message
    }

    It 'asks by name only, in any vault, and never as plain text' {
        Read-TestSecret -Name 'parameters' | Should -BeExactly 'Name=parameters; Vault=; AsPlainText=False'
    }

    It 'does not show the warnings of the vault' {
        $output = @(Read-TestSecret -Name 'warning')

        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType [securestring]
    }

    It 'returns nothing when the vault returns nothing' {
        Read-TestSecret -Name 'nothing' | Should -BeNullOrEmpty
    }

    It 'reads a name as text, never as a command' {
        $name = "x'; throw 'the name was run'; '"

        Read-TestSecret -Name $name | Should -BeExactly "Name=$name"
    }

    It 'closes its runspace, also after an error' {
        $before = @(Get-Runspace).Count

        $null = Read-TestSecret -Name 'good'
        { Read-TestSecret -Name 'broken' } | Should -Throw

        @(Get-Runspace).Count | Should -Be $before
    }

    It 'refuses an empty name' {
        { InModuleScope HeadStart { Get-HeadStartSecret -Name '' } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter 'Name'*"
    }
}
