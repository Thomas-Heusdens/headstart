# Tests for Get-HeadStartEcosystem: turns the fields of an os-release file into an OSV ecosystem name.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartEcosystem' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartEcosystem inside the module.
        .DESCRIPTION
            Get-HeadStartEcosystem is a private function, so it can only be called inside the module.
        .PARAMETER OsRelease
            The os-release fields, as ConvertFrom-HeadStartOsRelease returns them.
        .PARAMETER ErrorActionValue
            The -ErrorAction for Get-HeadStartEcosystem, Stop by default so an error can be caught.
        .EXAMPLE
            Invoke-Ecosystem -OsRelease @{ ID = 'debian'; VERSION_ID = '12' }
            Returns 'Debian:12'.
        #>
        function script:Invoke-Ecosystem {
            param([hashtable]$OsRelease, [string]$ErrorActionValue = 'Stop')

            InModuleScope HeadStart -Parameters @{ OsRelease = $OsRelease; ErrorActionValue = $ErrorActionValue } {
                param($OsRelease, $ErrorActionValue)
                Get-HeadStartEcosystem -OsRelease $OsRelease -ErrorAction $ErrorActionValue
            }
        }

        <#
        .SYNOPSIS
            Test helper: returns the error that Get-HeadStartEcosystem writes, or 'no error'.
        .DESCRIPTION
            Runs the function with -ErrorAction Stop and catches the error record.
        .PARAMETER OsRelease
            The os-release fields.
        .EXAMPLE
            Get-EcosystemError -OsRelease @{ ID = 'kali' }
            Returns the error record of an unsupported operating system.
        #>
        function script:Get-EcosystemError {
            param([hashtable]$OsRelease)

            try {
                Invoke-Ecosystem -OsRelease $OsRelease
                'no error'
            } catch {
                $_
            }
        }

        <#
        .SYNOPSIS
            Test helper: reads a saved os-release file into its fields.
        .DESCRIPTION
            Uses ConvertFrom-HeadStartOsRelease, which has its own tests.
        .PARAMETER File
            File name in tests/Fixtures/os-release.
        .EXAMPLE
            Read-OsReleaseFixture -File 'debian-12.os-release'
            Returns the fields of the saved Debian 12 file.
        #>
        function script:Read-OsReleaseFixture {
            param([string]$File)

            $path = Join-Path -Path $PSScriptRoot -ChildPath "../../Fixtures/os-release/$File"
            $lines = Get-Content -LiteralPath $path
            InModuleScope HeadStart -Parameters @{ Lines = $lines } {
                param([string[]]$Lines)
                ConvertFrom-HeadStartOsRelease -Content $Lines
            }
        }

        $script:expected = Import-PowerShellDataFile -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/os-release/Ecosystems.psd1')
    }

    Context 'Debian and Ubuntu releases' {
        It 'returns the ecosystem from Ecosystems.psd1 for <_>' -ForEach @(
            'debian-11.os-release'
            'debian-12.os-release'
            'debian-13.os-release'
            'ubuntu-22.04.os-release'
            'ubuntu-24.04.os-release'
        ) {
            $fields = Read-OsReleaseFixture -File $_

            $result = Invoke-Ecosystem -OsRelease $fields

            $result | Should -BeOfType ([string])
            $result | Should -BeExactly $script:expected[$_]
        }

        It 'returns Ubuntu:<VersionId> without :LTS for a release that is not LTS' -ForEach @(
            @{ VersionId = '24.10'; Version = '24.10 (Oracular Oriole)' }
        ) {
            $result = Invoke-Ecosystem -OsRelease @{ ID = 'ubuntu'; VERSION_ID = $VersionId; VERSION = $Version }

            $result | Should -BeExactly "Ubuntu:$VersionId"
        }

        It 'returns Ubuntu without :LTS when VERSION is missing' {
            Invoke-Ecosystem -OsRelease @{ ID = 'ubuntu'; VERSION_ID = '22.04' } | Should -BeExactly 'Ubuntu:22.04'
        }

        It 'does not take LTS inside another word as the LTS mark' {
            Invoke-Ecosystem -OsRelease @{ ID = 'ubuntu'; VERSION_ID = '22.04'; VERSION = '22.04 (FAULTSAFE)' } |
                Should -BeExactly 'Ubuntu:22.04'
        }
    }

    Context 'operating systems that are not supported' {
        It 'refuses <File> with a reason that contains <Fragment>' -ForEach @(
            @{ File = 'kali-rolling.os-release'; Fragment = "Operating system 'kali' (like debian) is not supported. HeadStart scans Debian and Ubuntu only." }
            @{ File = 'rockylinux-9.os-release'; Fragment = "Operating system 'rocky' (like rhel centos fedora) is not supported. HeadStart scans Debian and Ubuntu only." }
            @{ File = 'debian-testing.os-release'; Fragment = 'Debian without a release number in VERSION_ID (testing or unstable) is not supported*' }
        ) {
            $caught = Get-EcosystemError -OsRelease (Read-OsReleaseFixture -File $File)

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartOsNotSupported*'
            $caught.Exception.Message | Should -BeLike $Fragment
        }

        It 'refuses an os-release file without ID' {
            $caught = Get-EcosystemError -OsRelease @{ NAME = 'Something' }

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartOsNotSupported*'
            $caught.Exception.Message | Should -Be 'The os-release file has no ID, so the operating system is unknown. HeadStart scans Debian and Ubuntu only.'
        }

        It 'refuses an empty os-release file' {
            (Get-EcosystemError -OsRelease @{}).FullyQualifiedErrorId | Should -BeLike 'HeadStartOsNotSupported*'
        }

        It 'refuses ID <Id>: the ID must be lower case and exact' -ForEach @(
            @{ Id = 'Debian' }
            @{ Id = 'ubuntu-core' }
        ) {
            (Get-EcosystemError -OsRelease @{ ID = $Id; VERSION_ID = '12' }).FullyQualifiedErrorId |
                Should -BeLike 'HeadStartOsNotSupported*'
        }

        It 'refuses Debian VERSION_ID <VersionId>, which is not a release number' -ForEach @(
            @{ VersionId = '12.4' }
            @{ VersionId = '' }
            @{ VersionId = 'bookworm' }
        ) {
            $caught = Get-EcosystemError -OsRelease @{ ID = 'debian'; VERSION_ID = $VersionId }

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartOsNotSupported*'
            $caught.Exception.Message | Should -BeLike 'Debian*VERSION_ID*'
        }

        It 'refuses Ubuntu VERSION_ID <VersionId>, which is not a release number such as 22.04' -ForEach @(
            @{ VersionId = $null }
            @{ VersionId = '22.04.1' }
            @{ VersionId = '22' }
        ) {
            $fields = @{ ID = 'ubuntu'; VERSION = '22.04 LTS' }
            if ($null -ne $VersionId) {
                $fields['VERSION_ID'] = $VersionId
            }

            $caught = Get-EcosystemError -OsRelease $fields

            $caught.FullyQualifiedErrorId | Should -BeLike 'HeadStartOsNotSupported*'
            $caught.Exception.Message | Should -BeLike 'Ubuntu*VERSION_ID*'
        }

        It 'does not repeat an ID that is not a valid os-release ID' {
            $caught = Get-EcosystemError -OsRelease @{ ID = 'evil; rm -rf ~' }

            $caught.Exception.Message | Should -Be 'The os-release file has an ID that is not valid. HeadStart scans Debian and Ubuntu only.'
        }

        It 'leaves out an ID_LIKE that is not a valid list of IDs' {
            $caught = Get-EcosystemError -OsRelease @{ ID = 'other'; ID_LIKE = 'debian; reboot' }

            $caught.Exception.Message | Should -Be "Operating system 'other' is not supported. HeadStart scans Debian and Ubuntu only."
        }

        It 'does not stop the caller and returns nothing' {
            $result = Invoke-Ecosystem -OsRelease @{ ID = 'kali' } -ErrorActionValue 'SilentlyContinue'

            $result | Should -BeNullOrEmpty
        }
    }

    Context 'with invalid parameters' {
        It 'rejects $null os-release fields' {
            { InModuleScope HeadStart { Get-HeadStartEcosystem -OsRelease $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
