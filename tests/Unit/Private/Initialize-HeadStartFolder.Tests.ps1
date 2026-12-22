# Tests for Initialize-HeadStartFolder: creates a folder and checks that files can be written in it.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Initialize-HeadStartFolder' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Initialize-HeadStartFolder inside the module.
        .PARAMETER Path
            The folder.
        .PARAMETER SettingName
            The name of the setting that holds the folder.
        .EXAMPLE
            Invoke-Initialize -Path 'TestDrive:/reports'
            Creates the folder and checks it.
        #>
        function script:Invoke-Initialize {
            param([string]$Path, [string]$SettingName = 'ReportPath')

            InModuleScope HeadStart -Parameters @{ Path = $Path; SettingName = $SettingName } {
                param($Path, $SettingName)
                Initialize-HeadStartFolder -Path $Path -SettingName $SettingName
            }
        }
    }

    It 'creates a folder that does not exist, returns nothing and leaves the folder empty' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'new/deeper'

        $result = Invoke-Initialize -Path $folder

        $result | Should -BeNullOrEmpty
        Test-Path -LiteralPath $folder -PathType Container | Should -BeTrue
        @(Get-ChildItem -LiteralPath $folder -Force).Count | Should -Be 0
    }

    It 'keeps the files in a folder that exists' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'existing'
        $null = New-Item -Path $folder -ItemType Directory
        Set-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'old.txt') -Value 'old'

        Invoke-Initialize -Path $folder

        @(Get-ChildItem -LiteralPath $folder -Force).Name | Should -Be 'old.txt'
    }

    It 'reads a relative folder from the current location' {
        Push-Location -LiteralPath $TestDrive
        try {
            Invoke-Initialize -Path 'relative'
        } finally {
            Pop-Location
        }

        Test-Path -LiteralPath (Join-Path -Path $TestDrive -ChildPath 'relative') -PathType Container | Should -BeTrue
    }

    It 'throws an error that names the setting when the folder cannot be created' {
        # A file with the name of the folder: the folder cannot be created.
        $blocked = Join-Path -Path $TestDrive -ChildPath 'blocked'
        Set-Content -LiteralPath $blocked -Value 'not a folder'

        { Invoke-Initialize -Path $blocked -SettingName 'LogPath' } |
            Should -Throw -ExpectedMessage "HeadStart cannot write to the folder '*blocked' of the setting LogPath:*Choose another folder*"
    }

    It 'throws when no file can be written in the folder' {
        # A mock cannot convert the text 'utf8NoBOM' for -Encoding, so that check is left out.
        Mock -ModuleName HeadStart Set-Content -RemoveParameterType 'Encoding' { throw 'Access is denied.' }

        { Invoke-Initialize -Path (Join-Path -Path $TestDrive -ChildPath 'denied') } |
            Should -Throw -ExpectedMessage '*of the setting ReportPath: Access is denied.*'
    }

    It 'refuses an empty path' {
        { Invoke-Initialize -Path '' } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
    }
}
