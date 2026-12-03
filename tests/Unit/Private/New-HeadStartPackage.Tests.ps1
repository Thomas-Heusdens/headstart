# Tests for New-HeadStartPackage: the factory for HeadStart.Package objects.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'New-HeadStartPackage' {
    Context 'with valid input' {
        It 'returns an object with PSTypeName HeadStart.Package' {
            $result = InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                    -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
            }

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.Package'
        }

        It 'has exactly the fields of the HeadStart.Package contract, in order' {
            $result = InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                    -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
            }

            $result.PSObject.Properties.Name -join ',' |
                Should -Be 'Host,Name,Version,SourceName,SourceVersion,Running'
        }

        It 'sets the package fields from the parameters' {
            $result = InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                New-HeadStartPackage -TargetHost $targetHost -Name 'libxxhash0' -Version '0.8.1-1+b1' `
                    -SourceName 'xxhash' -SourceVersion '0.8.1-1' -Running 'No'
            }

            $result.Name | Should -Be 'libxxhash0'
            $result.Version | Should -Be '0.8.1-1+b1'
            $result.SourceName | Should -Be 'xxhash'
            $result.SourceVersion | Should -Be '0.8.1-1'
            $result.Running | Should -Be 'No'
        }

        It 'keeps a reference to the same host object, not a copy' {
            $isSameObject = InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                $package = New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                    -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
                [object]::ReferenceEquals($package.Host, $targetHost)
            }

            $isSameObject | Should -BeTrue
        }

        It 'sets Running to Unknown when it is not given' {
            $result = InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                    -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
            }

            $result.Running | Should -Be 'Unknown'
        }

        It 'accepts Running <_>' -ForEach @('Yes', 'No', 'Unknown') {
            $result = InModuleScope HeadStart -Parameters @{ Running = $_ } {
                param($Running)
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                New-HeadStartPackage -TargetHost $targetHost -Name 'apache2' -Version '2.4.71-1~deb13u1' `
                    -SourceName 'apache2' -SourceVersion '2.4.71-1~deb13u1' -Running $Running
            }

            $result.Running | Should -Be $_
        }

        It 'accepts a version with an epoch' {
            $result = InModuleScope HeadStart {
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                New-HeadStartPackage -TargetHost $targetHost -Name 'zlib1g' -Version '1:1.2.13.dfsg-1' `
                    -SourceName 'zlib' -SourceVersion '1:1.2.13.dfsg-1'
            }

            $result.Version | Should -Be '1:1.2.13.dfsg-1'
        }
    }

    Context 'with invalid input' {
        It 'rejects a host object that is not a HeadStart.Host' {
            {
                InModuleScope HeadStart {
                    $notAHost = [PSCustomObject]@{ Address = 'host01.example.test'; Port = 22 }
                    New-HeadStartPackage -TargetHost $notAHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                        -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Host*'
        }

        It 'rejects a missing host ($null)' {
            {
                InModuleScope HeadStart {
                    New-HeadStartPackage -TargetHost $null -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                        -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an unknown Running value' {
            {
                InModuleScope HeadStart {
                    $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                    New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' `
                        -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16' -Running 'Maybe'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a package name with an architecture suffix' {
            {
                InModuleScope HeadStart {
                    $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                    New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3:amd64' -Version '3.0.13-0ubuntu3.16' `
                        -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an empty <_>' -ForEach @('Name', 'Version', 'SourceName', 'SourceVersion') {
            $parameters = @{ Name = 'libssl3'; Version = '3.0.13-0ubuntu3.16'; SourceName = 'openssl'; SourceVersion = '3.0.13-0ubuntu3.16' }
            $parameters[$_] = ''
            {
                InModuleScope HeadStart -Parameters @{ Splat = $parameters } {
                    param($Splat)
                    $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
                    New-HeadStartPackage -TargetHost $targetHost @Splat
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
