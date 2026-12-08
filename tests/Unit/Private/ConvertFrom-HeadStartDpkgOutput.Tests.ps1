# Tests for ConvertFrom-HeadStartDpkgOutput: reads the lines of the dpkg-query package list.
# The fixtures in tests/Fixtures/dpkg are real dpkg-query output of Debian 12 and Ubuntu 24.04.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertFrom-HeadStartDpkgOutput' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs ConvertFrom-HeadStartDpkgOutput inside the module.
        .DESCRIPTION
            Returns the packages in Packages and the errors written in Errors, so a test can check
            both. ConvertFrom-HeadStartDpkgOutput is private, so it runs inside the module.
        .PARAMETER Content
            The lines to read.
        .EXAMPLE
            Invoke-DpkgParser -Content "ii `tbash`t5.2.15-2+b7`tbash`t5.2.15-2"
            Returns one package and no errors.
        #>
        function script:Invoke-DpkgParser {
            param([AllowEmptyCollection()][string[]]$Content)

            InModuleScope HeadStart -Parameters @{ Lines = $Content } {
                param($Lines)
                $parseErrors = $null
                $packages = @(ConvertFrom-HeadStartDpkgOutput -Content $Lines -ErrorAction SilentlyContinue -ErrorVariable parseErrors)
                @{ Packages = $packages; Errors = @($parseErrors) }
            }
        }

        <#
        .SYNOPSIS
            Test helper: reads a saved dpkg-query output from the fixtures.
        .PARAMETER Name
            File name in tests/Fixtures/dpkg.
        .EXAMPLE
            Get-DpkgFixture -Name 'debian-12.txt'
        #>
        function script:Get-DpkgFixture {
            param([string]$Name)

            Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath "../../Fixtures/dpkg/$Name")
        }

        <#
        .SYNOPSIS
            Test helper: returns the parsed packages with a name.
        .DESCRIPTION
            The caller wraps the call in @( ): a function that returns one hashtable returns the
            hashtable itself, whose Count is its number of keys.
        .PARAMETER Packages
            The parsed packages.
        .PARAMETER Name
            The binary package name.
        .EXAMPLE
            @(Select-ParsedPackage -Packages $result.Packages -Name 'libc6')
        #>
        function script:Select-ParsedPackage {
            param([object[]]$Packages, [string]$Name)

            $Packages | Where-Object { $_.Name -eq $Name }
        }
    }

    Context 'real output of Debian 12' {
        BeforeAll {
            $script:debian = Invoke-DpkgParser -Content (Get-DpkgFixture -Name 'debian-12.txt')
        }

        It 'returns one hashtable per installed package and writes no error' {
            $script:debian.Packages.Count | Should -Be 132
            $script:debian.Errors.Count | Should -Be 0
            $script:debian.Packages | ForEach-Object { $_ | Should -BeOfType ([hashtable]) }
        }

        It 'returns exactly the fields Name, Version, SourceName and SourceVersion' {
            $script:debian.Packages | ForEach-Object {
                ($_.Keys | Sort-Object) -join ',' | Should -Be 'Name,SourceName,SourceVersion,Version'
            }
        }

        It 'keeps the binary and the source package of openssh-server' {
            $package = @(Select-ParsedPackage -Packages $script:debian.Packages -Name 'openssh-server')

            $package.Count | Should -Be 1
            $package[0].Version | Should -BeExactly '1:9.2p1-2+deb12u10'
            $package[0].SourceName | Should -BeExactly 'openssh'
            $package[0].SourceVersion | Should -BeExactly '1:9.2p1-2+deb12u10'
        }

        It 'keeps a binary version with an epoch that its source version does not have' {
            $package = @(Select-ParsedPackage -Packages $script:debian.Packages -Name 'bsdutils')

            $package[0].Version | Should -BeExactly '1:2.38.1-5+deb12u3'
            $package[0].SourceName | Should -BeExactly 'util-linux'
            $package[0].SourceVersion | Should -BeExactly '2.38.1-5+deb12u3'
        }

        It 'keeps a rebuilt binary version (+b2) apart from its source version' {
            $package = @(Select-ParsedPackage -Packages $script:debian.Packages -Name 'e2fsprogs')

            $package[0].Version | Should -BeExactly '1.47.0-2+b2'
            $package[0].SourceVersion | Should -BeExactly '1.47.0-2'
        }

        It 'keeps a version with a tilde' {
            @(Select-ParsedPackage -Packages $script:debian.Packages -Name 'dbus')[0].Version | Should -BeExactly '1.14.10-1~deb12u1'
        }

        It 'returns fields that New-HeadStartPackage accepts as they are' {
            $created = InModuleScope HeadStart -Parameters @{ Packages = $script:debian.Packages } {
                param($Packages)
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                foreach ($fields in $Packages) {
                    New-HeadStartPackage -TargetHost $targetHost @fields
                }
            }

            @($created).Count | Should -Be 132
        }
    }

    Context 'real output of Ubuntu 24.04' {
        It 'returns every installed package with its Ubuntu version' {
            $result = Invoke-DpkgParser -Content (Get-DpkgFixture -Name 'ubuntu-24.04.txt')

            $result.Packages.Count | Should -Be 92
            $result.Errors.Count | Should -Be 0
            @(Select-ParsedPackage -Packages $result.Packages -Name 'e2fsprogs')[0].Version | Should -BeExactly '1.47.0-2.4~exp1ubuntu4.1'
            @(Select-ParsedPackage -Packages $result.Packages -Name 'libc6')[0].SourceName | Should -BeExactly 'glibc'
        }
    }

    Context 'real output with a second architecture and a removed package' {
        BeforeAll {
            $script:edge = Invoke-DpkgParser -Content (Get-DpkgFixture -Name 'debian-12-multiarch-removed.txt')
        }

        It 'skips the removed package whose configuration files are left (rc)' {
            @(Select-ParsedPackage -Packages $script:edge.Packages -Name 'cron').Count | Should -Be 0
        }

        It 'keeps a package that is installed for two architectures once' {
            @(Select-ParsedPackage -Packages $script:edge.Packages -Name 'libc6').Count | Should -Be 1
            @(Select-ParsedPackage -Packages $script:edge.Packages -Name 'zlib1g').Count | Should -Be 1
        }

        It 'returns the other packages and writes no error' {
            # 95 lines: 1 removed package and 4 packages listed twice.
            $script:edge.Packages.Count | Should -Be 90
            $script:edge.Errors.Count | Should -Be 0
        }
    }

    Context 'package states' {
        It 'keeps a package in state <Status>, because its files can be on disk' -ForEach @(
            @{ Status = 'ii ' }
            @{ Status = 'hi ' }
            @{ Status = 'iU ' }
            @{ Status = 'iF ' }
            @{ Status = 'iH ' }
            @{ Status = 'iW ' }
            @{ Status = 'it ' }
            @{ Status = 'iHR' }
            @{ Status = 'ri ' }
        ) {
            $result = Invoke-DpkgParser -Content "$Status`topenssl`t3.0.17-1~deb12u2`topenssl`t3.0.17-1~deb12u2"

            $result.Packages.Count | Should -Be 1
            $result.Errors.Count | Should -Be 0
        }

        It 'skips a package in state <Status>' -ForEach @(
            @{ Status = 'rc ' }
            @{ Status = 'pc ' }
            @{ Status = 'un ' }
            @{ Status = 'pn ' }
        ) {
            $result = Invoke-DpkgParser -Content "$Status`topenssl`t3.0.17-1~deb12u2`topenssl`t3.0.17-1~deb12u2"

            $result.Packages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
        }
    }

    Context 'empty lines and empty input' {
        It 'skips empty lines anywhere in the output' {
            $lines = @('', "ii `tbash`t5.2.15-2+b7`tbash`t5.2.15-2", '   ', "ii `tsed`t4.9-1`tsed`t4.9-1", '')

            $result = Invoke-DpkgParser -Content $lines

            $result.Packages | ForEach-Object Name | Should -Be @('bash', 'sed')
            $result.Errors.Count | Should -Be 0
        }

        It 'returns nothing and writes no error for an empty output' {
            $result = Invoke-DpkgParser -Content @()

            $result.Packages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
        }

        It 'keeps two versions of one package as two packages' {
            $lines = @(
                "ii `tlinux-libc-dev`t6.1.158-1`tlinux`t6.1.158-1"
                "iU `tlinux-libc-dev`t6.1.159-1`tlinux`t6.1.159-1"
            )

            (Invoke-DpkgParser -Content $lines).Packages.Count | Should -Be 2
        }
    }

    Context 'a line that is not a valid package line' {
        It 'writes error HeadStartDpkgLineInvalid with the line number for <Case>' -ForEach @(
            @{ Case = 'too few fields'; Line = "ii `tbash`t5.2.15-2+b7`tbash"; Reason = 'expected 5 fields separated by tabs, found 4' }
            @{ Case = 'too many fields'; Line = "ii `tbash`t5.2.15-2+b7`tbash`t5.2.15-2`textra"; Reason = 'expected 5 fields separated by tabs, found 6' }
            @{ Case = 'a line without tabs'; Line = 'debconf: delaying package configuration'; Reason = 'expected 5 fields separated by tabs, found 1' }
            @{ Case = 'an unknown status'; Line = "zz `tbash`t5.2.15-2+b7`tbash`t5.2.15-2"; Reason = 'the status is not a dpkg status' }
            @{ Case = 'a status in lower case where dpkg uses upper case'; Line = "ih `tbash`t5.2.15-2+b7`tbash`t5.2.15-2"; Reason = 'the status is not a dpkg status' }
            @{ Case = 'a name in upper case'; Line = "ii `tBash`t5.2.15-2+b7`tbash`t5.2.15-2"; Reason = 'the package name is not valid' }
            @{ Case = 'a name of one character'; Line = "ii `tb`t5.2.15-2+b7`tbash`t5.2.15-2"; Reason = 'the package name is not valid' }
            @{ Case = 'a name that starts with a hyphen'; Line = "ii `t-oProxyCommand=calc`t1.0-1`tbash`t1.0-1"; Reason = 'the package name is not valid' }
            @{ Case = 'a name with an architecture'; Line = "ii `tlibc6:amd64`t2.36-9`tglibc`t2.36-9"; Reason = 'the package name is not valid' }
            @{ Case = 'an invalid source name'; Line = "ii `tbash`t5.2.15-2+b7`tbash shell`t5.2.15-2"; Reason = 'the source package name is not valid' }
            @{ Case = 'an empty source name'; Line = "ii `tbash`t5.2.15-2+b7`t`t5.2.15-2"; Reason = 'the source package name is not valid' }
            @{ Case = 'a version with a space'; Line = "ii `tbash`t5.2 15`tbash`t5.2.15-2"; Reason = 'the version is not valid' }
            @{ Case = 'a version with a command'; Line = "ii `tbash`t`$(reboot)`tbash`t5.2.15-2"; Reason = 'the version is not valid' }
            @{ Case = 'an empty version'; Line = "ii `tbash`t`tbash`t5.2.15-2"; Reason = 'the version is not valid' }
            @{ Case = 'an epoch that is not a number'; Line = "ii `tbash`tx:5.2.15-2`tbash`t5.2.15-2"; Reason = 'the version is not valid' }
            @{ Case = 'an invalid source version'; Line = "ii `tbash`t5.2.15-2+b7`tbash`t5.2.15_2"; Reason = 'the source version is not valid' }
        ) {
            $lines = @("ii `tsed`t4.9-1`tsed`t4.9-1", $Line)

            $result = Invoke-DpkgParser -Content $lines

            $result.Errors.Count | Should -Be 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartDpkgLineInvalid,*'
            $result.Errors[0].Exception.Message | Should -BeLike "Line 2 of the dpkg-query output is not a package line: $Reason.*"
        }

        It 'still returns the valid lines before and after it' {
            $lines = @("ii `tsed`t4.9-1`tsed`t4.9-1", 'not a package line', "ii `tbash`t5.2.15-2+b7`tbash`t5.2.15-2")

            $result = Invoke-DpkgParser -Content $lines

            $result.Packages | ForEach-Object Name | Should -Be @('sed', 'bash')
            $result.Errors.Count | Should -Be 1
        }

        It 'shows the line in the error without control characters and cut at 200 characters' {
            $line = "ii `tbash`t5.2`e[31m" + ('x' * 300) + "`tbash`t5.2.15-2"

            $message = (Invoke-DpkgParser -Content $line).Errors[0].Exception.Message

            # Contains and EndsWith: in -BeLike, the [ of [31m would start a wildcard pattern.
            $message | Should -Not -Match '\p{Cc}'
            $message.Contains("Line: ii bash 5.2 [31m$('x' * 50)") | Should -BeTrue
            $message.EndsWith('...') | Should -BeTrue
            $message.Contains('x' * 200) | Should -BeFalse
        }
    }

    Context 'parameter validation' {
        It 'rejects $null' {
            { InModuleScope HeadStart { ConvertFrom-HeadStartDpkgOutput -Content $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
