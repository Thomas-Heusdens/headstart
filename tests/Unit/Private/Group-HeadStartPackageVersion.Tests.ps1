# Tests for Group-HeadStartPackageVersion: turns packages into unique, sorted lookup keys
# (ecosystem, source package, source version), each with the packages it covers.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Group-HeadStartPackageVersion' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: creates a HeadStart.Package inside the module.
        .DESCRIPTION
            Creates a Ready host with the given address and ecosystem (unless a host is passed) and
            one package on it. The factories are private, so they run inside the module.
        .PARAMETER Ecosystem
            OSV ecosystem of the host; $null for a host without ecosystem.
        .PARAMETER SourceName
            Source package name.
        .PARAMETER SourceVersion
            Source package version.
        .PARAMETER Name
            Binary package name; the source name when left out.
        .PARAMETER Version
            Binary package version; the source version when left out.
        .PARAMETER Address
            Address of the host.
        .PARAMETER TargetHost
            An existing host to put the package on, instead of a new one.
        .EXAMPLE
            New-TestPackage -Ecosystem 'Debian:12' -SourceName 'glibc' -SourceVersion '2.36-9'
            Creates the package glibc 2.36-9 on a new Debian 12 host.
        #>
        function script:New-TestPackage {
            param(
                [AllowNull()][string]$Ecosystem = 'Debian:12',
                [string]$SourceName = 'glibc',
                [string]$SourceVersion = '2.36-9',
                [string]$Name,
                [string]$Version,
                [string]$Address = 'host01.example.test',
                [PSCustomObject]$TargetHost
            )

            $arguments = @{
                Ecosystem     = $Ecosystem
                SourceName    = $SourceName
                SourceVersion = $SourceVersion
                Name          = $(if ($Name) { $Name } else { $SourceName })
                Version       = $(if ($Version) { $Version } else { $SourceVersion })
                Address       = $Address
                TargetHost    = $TargetHost
            }
            InModuleScope HeadStart -Parameters $arguments {
                param($Ecosystem, $SourceName, $SourceVersion, $Name, $Version, $Address, $TargetHost)
                if (-not $TargetHost) {
                    $hostFields = @{ Address = $Address; Port = 22; User = 'scanuser'; Status = 'Ready'; Os = 'debian'; OsVersion = '12' }
                    if ($Ecosystem) {
                        $hostFields['Ecosystem'] = $Ecosystem
                    }
                    $TargetHost = New-HeadStartHost @hostFields
                }
                New-HeadStartPackage -TargetHost $TargetHost -Name $Name -Version $Version -SourceName $SourceName -SourceVersion $SourceVersion
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Group-HeadStartPackageVersion inside the module.
        .DESCRIPTION
            Returns what the function wrote to the output, unchanged, so a test can check that it
            is one List.
        .PARAMETER Package
            The packages to group.
        .EXAMPLE
            Invoke-Group -Package $packages
            Groups the packages.
        #>
        function script:Invoke-Group {
            param([AllowEmptyCollection()][object[]]$Package)

            InModuleScope HeadStart -Parameters @{ Package = $Package } {
                param($Package)
                , (Group-HeadStartPackageVersion -Package $Package)
            }
        }
    }

    Context 'grouping' {
        It 'returns one key for the same source package version on two hosts, with both packages' {
            $first = New-TestPackage -Address 'host01.example.test'
            $second = New-TestPackage -Address 'host02.example.test'

            $result = Invoke-Group -Package @($first, $second)

            $result.Count | Should -Be 1
            $result[0].Ecosystem | Should -BeExactly 'Debian:12'
            $result[0].Name | Should -BeExactly 'glibc'
            $result[0].Version | Should -BeExactly '2.36-9'
            $result[0].Packages.Count | Should -Be 2
            [object]::ReferenceEquals($result[0].Packages[0], $first) | Should -BeTrue
            [object]::ReferenceEquals($result[0].Packages[1], $second) | Should -BeTrue
        }

        It 'returns one key for two binary packages built from the same source package' {
            $libssl = New-TestPackage -SourceName 'openssl' -SourceVersion '3.0.17-1~deb12u2' -Name 'libssl3'
            $targetHost = $libssl.Host
            $openssl = New-TestPackage -SourceName 'openssl' -SourceVersion '3.0.17-1~deb12u2' -Name 'openssl' -TargetHost $targetHost

            $result = Invoke-Group -Package @($libssl, $openssl)

            $result.Count | Should -Be 1
            $result[0].Name | Should -BeExactly 'openssl'
            $result[0].Packages.Name | Should -Be @('libssl3', 'openssl')
        }

        It 'uses the source package name and version, not the binary ones' {
            $bash = New-TestPackage -SourceName 'bash' -SourceVersion '5.2.15-2' -Name 'bash' -Version '5.2.15-2+b13'

            $result = Invoke-Group -Package @($bash)

            $result[0].Name | Should -BeExactly 'bash'
            $result[0].Version | Should -BeExactly '5.2.15-2'
        }

        It 'returns separate keys for the same package and version in two ecosystems' {
            $debian = New-TestPackage -Ecosystem 'Debian:12' -SourceName 'zlib' -SourceVersion '1:1.2.13.dfsg-1'
            $ubuntu = New-TestPackage -Ecosystem 'Ubuntu:24.04:LTS' -SourceName 'zlib' -SourceVersion '1:1.2.13.dfsg-1' -Address 'host02.example.test'

            $result = Invoke-Group -Package @($debian, $ubuntu)

            $result.Count | Should -Be 2
            $result.Ecosystem | Should -Be @('Debian:12', 'Ubuntu:24.04:LTS')
        }

        It 'returns separate keys for two versions of the same package' {
            $old = New-TestPackage -SourceVersion '2.36-9'
            $new = New-TestPackage -SourceVersion '2.36-9+deb12u13' -Address 'host02.example.test'

            $result = Invoke-Group -Package @($new, $old)

            $result.Count | Should -Be 2
            $result.Version | Should -Be @('2.36-9', '2.36-9+deb12u13')
        }

        It 'looks up a version present on 1000 hosts only once' {
            $packages = foreach ($number in 1..1000) {
                New-TestPackage -Address ('host{0:d4}.example.test' -f $number)
            }

            $result = Invoke-Group -Package $packages

            $result.Count | Should -Be 1
            $result[0].Packages.Count | Should -Be 1000
        }
    }

    Context 'order' {
        It 'sorts the keys by ecosystem, name and version in ordinal order, whatever the input order' {
            $packages = @(
                New-TestPackage -Ecosystem 'Ubuntu:24.04:LTS' -SourceName 'apt' -SourceVersion '2.7.14'
                New-TestPackage -SourceName 'libc6' -SourceVersion '1'
                New-TestPackage -SourceName 'libc-bin' -SourceVersion '1'
                New-TestPackage -SourceName 'libc' -SourceVersion '1b'
                New-TestPackage -SourceName 'libc' -SourceVersion '1B'
            )

            $forward = Invoke-Group -Package $packages
            [array]::Reverse($packages)
            $backward = Invoke-Group -Package $packages

            $expected = @('Debian:12 libc 1B', 'Debian:12 libc 1b', 'Debian:12 libc-bin 1', 'Debian:12 libc6 1', 'Ubuntu:24.04:LTS apt 2.7.14')
            @($forward | ForEach-Object { '{0} {1} {2}' -f $_.Ecosystem, $_.Name, $_.Version }) | Should -BeExactly $expected
            @($backward | ForEach-Object { '{0} {1} {2}' -f $_.Ecosystem, $_.Name, $_.Version }) | Should -BeExactly $expected
        }

        It 'keeps the packages of a key in input order' {
            $packages = foreach ($number in 3, 1, 2) {
                New-TestPackage -Address ('host0{0}.example.test' -f $number)
            }

            $result = Invoke-Group -Package $packages

            # One by one: .Host.Address on the array of hosts would call the Address() method of the array.
            @($result[0].Packages | ForEach-Object { $_.Host.Address }) | Should -Be @('host03.example.test', 'host01.example.test', 'host02.example.test')
        }
    }

    Context 'result' {
        It 'returns one List of hashtables with exactly Ecosystem, Name, Version and Packages' {
            $result = Invoke-Group -Package @(New-TestPackage)

            , $result | Should -BeOfType ([System.Collections.Generic.List[hashtable]])
            $result[0].Keys | Sort-Object | Should -Be @('Ecosystem', 'Name', 'Packages', 'Version')
            , $result[0].Packages | Should -BeOfType ([System.Collections.Generic.List[psobject]])
            $result[0].Packages[0].PSObject.TypeNames[0] | Should -BeExactly 'HeadStart.Package'
        }

        It 'returns an empty List for no packages' {
            $result = Invoke-Group -Package @()

            , $result | Should -BeOfType ([System.Collections.Generic.List[hashtable]])
            $result.Count | Should -Be 0
        }
    }

    Context 'invalid input' {
        It 'refuses a package whose host has no ecosystem, and names the reason' {
            $package = New-TestPackage -Ecosystem $null

            { Invoke-Group -Package @($package) } | Should -Throw -ExpectedMessage '*has no OSV ecosystem*'
        }

        It 'refuses an object that is not a HeadStart.Package' {
            $other = [PSCustomObject]@{ PSTypeName = 'HeadStart.Host'; Address = 'host01.example.test' }

            { Invoke-Group -Package @($other) } | Should -Throw -ErrorId 'MismatchedPSTypeName*'
        }

        It 'refuses a null package' {
            { Invoke-Group -Package @($null) } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
