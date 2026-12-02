# Tests for the HeadStart module as a whole: manifest, import and exported functions.

BeforeAll {
    $script:moduleFolder = Join-Path -Path $PSScriptRoot -ChildPath '../../src/HeadStart'
    $script:manifestPath = Join-Path -Path $script:moduleFolder -ChildPath 'HeadStart.psd1'
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'HeadStart module' {
    It 'has a valid module manifest' {
        { Test-ModuleManifest -Path $script:manifestPath -ErrorAction Stop } | Should -Not -Throw
    }

    It 'has version 0.1.0' {
        (Import-PowerShellDataFile -Path $script:manifestPath).ModuleVersion | Should -Be '0.1.0'
    }

    It 'requires PowerShell 7.6 or later, Core edition' {
        $manifest = Import-PowerShellDataFile -Path $script:manifestPath
        $manifest.PowerShellVersion | Should -Be '7.6'
        $manifest.CompatiblePSEditions | Should -Be @('Core')
    }

    It 'imports without errors' {
        { Import-Module -Name $script:manifestPath -Force -ErrorAction Stop } | Should -Not -Throw
    }

    It 'exports exactly the functions in the Public folder' {
        $module = Import-Module -Name $script:manifestPath -Force -PassThru -ErrorAction Stop
        $publicFolder = Join-Path -Path $script:moduleFolder -ChildPath 'Public'
        $expected = @()
        if (Test-Path -LiteralPath $publicFolder) {
            $expected = @(Get-ChildItem -LiteralPath $publicFolder -Filter '*.ps1' -File).BaseName
        }

        (@($module.ExportedFunctions.Keys) | Sort-Object) -join ',' | Should -Be ((@($expected) | Sort-Object) -join ',')
    }
}
