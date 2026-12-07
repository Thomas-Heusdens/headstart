# Tests for ConvertFrom-HeadStartOsRelease: reads the lines of an os-release file into a hashtable.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-HeadStartOsRelease' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs ConvertFrom-HeadStartOsRelease inside the module.
        .DESCRIPTION
            ConvertFrom-HeadStartOsRelease is a private function, so it can only be called inside the module.
            The content is passed in a hashtable so that an array arrives as one argument.
        .PARAMETER Content
            The lines (or text) to convert.
        .EXAMPLE
            Invoke-Convert -Content @('ID=debian', 'VERSION_ID="12"')
            Returns @{ ID = 'debian'; VERSION_ID = '12' }.
        #>
        function script:Invoke-Convert {
            param([AllowEmptyCollection()][AllowEmptyString()][string[]]$Content)

            InModuleScope HeadStart -Parameters @{ Content = $Content } {
                param([string[]]$Content)
                ConvertFrom-HeadStartOsRelease -Content $Content
            }
        }

        $script:fixtureFolder = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/os-release'
    }

    Context 'with the saved os-release files' {
        It 'reads <File>: ID <Id>, VERSION_ID <VersionId>, ID_LIKE <IdLike>' -ForEach @(
            @{ File = 'debian-11.os-release'; Id = 'debian'; VersionId = '11'; IdLike = $null; Version = '11 (bullseye)' }
            @{ File = 'debian-12.os-release'; Id = 'debian'; VersionId = '12'; IdLike = $null; Version = '12 (bookworm)' }
            @{ File = 'debian-13.os-release'; Id = 'debian'; VersionId = '13'; IdLike = $null; Version = '13 (trixie)' }
            @{ File = 'debian-testing.os-release'; Id = 'debian'; VersionId = $null; IdLike = $null; Version = $null }
            @{ File = 'ubuntu-22.04.os-release'; Id = 'ubuntu'; VersionId = '22.04'; IdLike = 'debian'; Version = '22.04.5 LTS (Jammy Jellyfish)' }
            @{ File = 'ubuntu-24.04.os-release'; Id = 'ubuntu'; VersionId = '24.04'; IdLike = 'debian'; Version = '24.04.5 LTS (Noble Numbat)' }
            @{ File = 'kali-rolling.os-release'; Id = 'kali'; VersionId = '2026.4'; IdLike = 'debian'; Version = '2026.4' }
            @{ File = 'rockylinux-9.os-release'; Id = 'rocky'; VersionId = '9.9'; IdLike = 'rhel centos fedora'; Version = '9.9 (Blue Onyx)' }
        ) {
            $lines = Get-Content -LiteralPath (Join-Path -Path $script:fixtureFolder -ChildPath $File)

            $result = Invoke-Convert -Content $lines

            $result | Should -BeOfType ([hashtable])
            $result['ID'] | Should -BeExactly $Id
            $result['VERSION_ID'] | Should -Be $VersionId
            $result['ID_LIKE'] | Should -Be $IdLike
            $result['VERSION'] | Should -Be $Version
        }

        It 'reads every assignment of a file, so the count matches the lines with "="' {
            $lines = Get-Content -LiteralPath (Join-Path -Path $script:fixtureFolder -ChildPath 'rockylinux-9.os-release')

            $result = Invoke-Convert -Content $lines

            $result.Count | Should -Be @($lines | Where-Object { $_ -match '=' }).Count
        }
    }

    Context 'quoting' {
        It 'removes double quotes' {
            (Invoke-Convert -Content 'NAME="Debian GNU/Linux"')['NAME'] | Should -BeExactly 'Debian GNU/Linux'
        }

        It 'removes single quotes' {
            (Invoke-Convert -Content "NAME='Debian GNU/Linux'")['NAME'] | Should -BeExactly 'Debian GNU/Linux'
        }

        It 'keeps an unquoted value as it is' {
            (Invoke-Convert -Content 'ID=debian')['ID'] | Should -BeExactly 'debian'
        }

        It 'turns the escapes \" \\ \$ and \` inside double quotes into the plain character' {
            $line = 'PRETTY_NAME="say \"hi\" \\ \$HOME \`x\`"'

            (Invoke-Convert -Content $line)['PRETTY_NAME'] | Should -BeExactly 'say "hi" \ $HOME `x`'
        }

        It 'keeps a backslash inside single quotes' {
            (Invoke-Convert -Content "NAME='a\b'")['NAME'] | Should -BeExactly 'a\b'
        }

        It 'keeps an "=" inside the value' {
            (Invoke-Convert -Content 'NAME="a=b"')['NAME'] | Should -BeExactly 'a=b'
        }

        It 'keeps a value with only one quote as it is' {
            (Invoke-Convert -Content 'NAME="unfinished')['NAME'] | Should -BeExactly '"unfinished'
        }

        It 'returns an empty value as an empty string' {
            (Invoke-Convert -Content 'VARIANT=""')['VARIANT'] | Should -BeExactly ''
        }
    }

    Context 'lines that are not assignments' {
        It 'ignores comments and blank lines' {
            $result = Invoke-Convert -Content @('# a comment', '', '   ', 'ID=debian')

            $result.Keys | Should -Be @('ID')
        }

        It 'ignores a line without "=" or with a name that is not a variable name' {
            $result = Invoke-Convert -Content @('just text', '1ID=debian', 'export ID=ubuntu', 'ID=debian')

            $result.Keys | Should -Be @('ID')
            $result['ID'] | Should -Be 'debian'
        }

        It 'takes the last value of a name that appears twice, as a shell would' {
            (Invoke-Convert -Content @('ID=debian', 'ID=ubuntu'))['ID'] | Should -Be 'ubuntu'
        }
    }

    Context 'shapes of the input' {
        It 'reads lines with Windows line endings' {
            $result = Invoke-Convert -Content @("ID=debian`r", "VERSION_ID=`"12`"`r")

            $result['ID'] | Should -BeExactly 'debian'
            $result['VERSION_ID'] | Should -BeExactly '12'
        }

        It 'reads the whole file as one text' {
            $result = Invoke-Convert -Content "ID=debian`nVERSION_ID=`"12`"`n"

            $result['ID'] | Should -BeExactly 'debian'
            $result['VERSION_ID'] | Should -BeExactly '12'
        }

        It 'returns an empty hashtable for empty input' {
            $result = Invoke-Convert -Content @()

            $result | Should -BeOfType ([hashtable])
            $result.Count | Should -Be 0
        }
    }

    Context 'safety' {
        It 'never runs a command or expands a variable in a value' {
            $result = Invoke-Convert -Content @('NAME="$(Get-Date)"', 'HOME_URL=$env:USERPROFILE')

            $result['NAME'] | Should -BeExactly '$(Get-Date)'
            $result['HOME_URL'] | Should -BeExactly '$env:USERPROFILE'
        }
    }

    Context 'with invalid parameters' {
        It 'rejects $null content' {
            { InModuleScope HeadStart { ConvertFrom-HeadStartOsRelease -Content $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
