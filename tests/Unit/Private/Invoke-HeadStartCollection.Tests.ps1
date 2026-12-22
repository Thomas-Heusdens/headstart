# Tests for Invoke-HeadStartCollection: collects the packages of every Ready host, one by one or
# in parallel, with a progress bar.
# With MaxParallelHosts 1 the hosts run in the current runspace, so Invoke-HeadStartHostCollection
# is mocked there. In parallel, every host runs in its own runspace, where Pester mocks do not
# apply: those tests use hosts that fail without network (an operating system without a
# collector, or no ssh program on the PATH).

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartCollection' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: the fields of one test host, for New-HeadStartHost.
        .PARAMETER Number
            The host number: host<Number>.example.test.
        .PARAMETER Status
            Ready, or a failure status (which then gets a reason).
        .PARAMETER Os
            The Os of the host.
        .EXAMPLE
            New-HostField -Number 1
            Returns the fields of a Ready Debian 12 host host01.example.test.
        #>
        function script:New-HostField {
            param([int]$Number, [string]$Status = 'Ready', [string]$Os = 'debian')

            $fields = @{ Address = 'host{0:d2}.example.test' -f $Number; Port = 22; User = 'scanuser'; Status = $Status }
            if ($Status -eq 'Ready') {
                $fields['Os'] = $Os
                $fields['OsVersion'] = '12'
                $fields['Ecosystem'] = 'Debian:12'
            } else {
                $fields['Reason'] = 'Permission denied (publickey).'
            }
            $fields
        }

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartCollection inside the module.
        .DESCRIPTION
            Creates the hosts, runs the collection and returns the input hosts, the output, and the
            errors and warnings taken from the streams with 2>&1 and 3>&1.
        .PARAMETER HostFields
            One hashtable per host, from New-HostField.
        .PARAMETER MaxParallelHosts
            Number of hosts collected at the same time.
        .EXAMPLE
            Invoke-Collection -HostFields @((New-HostField -Number 1)) -MaxParallelHosts 1
        #>
        function script:Invoke-Collection {
            param([hashtable[]]$HostFields, [int]$MaxParallelHosts = 1)

            InModuleScope HeadStart -Parameters @{ HostFields = $HostFields; MaxParallelHosts = $MaxParallelHosts } {
                param($HostFields, $MaxParallelHosts)
                $hosts = @(foreach ($fields in $HostFields) { New-HeadStartHost @fields })
                $collectParameters = @{
                    InputObject           = $hosts
                    MaxParallelHosts      = $MaxParallelHosts
                    ConnectTimeoutSeconds = 5
                    CommandTimeoutSeconds = 60
                }
                $records = @(Invoke-HeadStartCollection @collectParameters 2>&1 3>&1)
                @{
                    Input    = $hosts
                    Output   = @($records | Where-Object { $_ -is [hashtable] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                }
            }
        }

        $script:mixedHosts = @(
            (New-HostField -Number 1)
            (New-HostField -Number 2 -Status 'LoginFailed')
            (New-HostField -Number 3)
            (New-HostField -Number 4)
        )
    }

    BeforeEach {
        Mock Write-Progress -ModuleName HeadStart { }
    }

    Context 'one host at a time (MaxParallelHosts 1)' {
        BeforeEach {
            # Two packages per host, named after the host; host03 fails its collection.
            Mock Invoke-HeadStartHostCollection -ModuleName HeadStart {
                $packages = [System.Collections.Generic.List[PSObject]]::new()
                if ($TargetHost.Address -eq 'host03.example.test') {
                    $failedHost = [PSCustomObject]@{ PSTypeName = 'HeadStart.Host'; Address = $TargetHost.Address; Status = 'CollectFailed'; Reason = 'ssh error for the test' }
                    return @{ Host = $failedHost; Packages = $packages }
                }
                foreach ($suffix in @('a', 'b')) {
                    $packages.Add([PSCustomObject]@{ PSTypeName = 'HeadStart.Package'; Host = $TargetHost; Name = "$($TargetHost.Address)-$suffix" })
                }
                @{ Host = $TargetHost; Packages = $packages }
            }
        }

        It 'returns one hashtable with the lists Hosts and Packages, and writes no error' {
            $result = Invoke-Collection -HostFields $script:mixedHosts

            $result.Output.Count | Should -Be 1
            ($result.Output[0].Keys | Sort-Object) -join ',' | Should -Be 'Hosts,Packages'
            $result.Output[0].Hosts.GetType().FullName | Should -BeLike 'System.Collections.Generic.List*'
            $result.Output[0].Packages.GetType().FullName | Should -BeLike 'System.Collections.Generic.List*'
            $result.Errors.Count | Should -Be 0
        }

        It 'collects only the Ready hosts, with both time limits' {
            Invoke-Collection -HostFields $script:mixedHosts | Out-Null

            Should -Invoke Invoke-HeadStartHostCollection -ModuleName HeadStart -Times 3 -Exactly
            Should -Invoke Invoke-HeadStartHostCollection -ModuleName HeadStart -Times 0 -Exactly -ParameterFilter { $TargetHost.Address -eq 'host02.example.test' }
            Should -Invoke Invoke-HeadStartHostCollection -ModuleName HeadStart -Times 3 -Exactly -ParameterFilter { $ConnectTimeoutSeconds -eq 5 -and $CommandTimeoutSeconds -eq 60 }
        }

        It 'passes the ssh configuration file to the collection of a host' {
            InModuleScope HeadStart -Parameters @{ ConfigPath = "$TestDrive/ssh_config" } {
                param($ConfigPath)
                $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Os 'debian' -OsVersion '12' -Ecosystem 'Debian:12'
                Invoke-HeadStartCollection -InputObject $targetHost -MaxParallelHosts 1 -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60 -SshConfigPath $ConfigPath | Out-Null
            }

            Should -Invoke Invoke-HeadStartHostCollection -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $SshConfigPath -eq "$TestDrive/ssh_config" }
        }

        It 'returns every host in the order of the input' {
            $hosts = (Invoke-Collection -HostFields $script:mixedHosts).Output[0].Hosts

            $hosts.Address | Should -Be @('host01.example.test', 'host02.example.test', 'host03.example.test', 'host04.example.test')
        }

        It 'returns the host objects themselves for a collected host and a host that was not Ready' {
            $result = Invoke-Collection -HostFields $script:mixedHosts

            foreach ($index in 0, 1, 3) {
                [object]::ReferenceEquals($result.Output[0].Hosts[$index], $result.Input[$index]) | Should -BeTrue
            }
        }

        It 'puts the CollectFailed host in the place of the host whose collection failed' {
            $result = Invoke-Collection -HostFields $script:mixedHosts

            $result.Output[0].Hosts[2].Status | Should -Be 'CollectFailed'
            $result.Output[0].Hosts[2].Reason | Should -Be 'ssh error for the test'
        }

        It 'returns the packages of every collected host, in host order' {
            $packages = (Invoke-Collection -HostFields $script:mixedHosts).Output[0].Packages

            $packages.Name | Should -Be @('host01.example.test-a', 'host01.example.test-b', 'host04.example.test-a', 'host04.example.test-b')
        }

        It 'keeps each package linked to the host object in Hosts' {
            $output = (Invoke-Collection -HostFields $script:mixedHosts).Output[0]

            [object]::ReferenceEquals($output.Packages[0].Host, $output.Hosts[0]) | Should -BeTrue
            [object]::ReferenceEquals($output.Packages[3].Host, $output.Hosts[3]) | Should -BeTrue
        }

        It 'shows the progress after each collected host and closes the progress bar' {
            Invoke-Collection -HostFields $script:mixedHosts | Out-Null

            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '0 of 3 host(s) collected' -and $PercentComplete -eq 0 }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '1 of 3 host(s) collected' -and $PercentComplete -eq 33 }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '3 of 3 host(s) collected' -and $PercentComplete -eq 100 }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Completed }
        }

        It 'passes the warnings of a collection on' {
            Mock Invoke-HeadStartHostCollection -ModuleName HeadStart {
                Write-Warning -Message "Running services on '$($TargetHost.Address)' are unknown."
                @{ Host = $TargetHost; Packages = [System.Collections.Generic.List[PSObject]]::new() }
            }

            (Invoke-Collection -HostFields @((New-HostField -Number 1))).Warnings.Count | Should -Be 1
        }

        It 'returns the hosts without collecting or showing progress when no host is Ready' {
            $hostFields = @((New-HostField -Number 1 -Status 'LoginFailed'), (New-HostField -Number 2 -Status 'NotSupported'))

            $result = Invoke-Collection -HostFields $hostFields

            $result.Output[0].Hosts.Count | Should -Be 2
            $result.Output[0].Packages.Count | Should -Be 0
            Should -Invoke Invoke-HeadStartHostCollection -ModuleName HeadStart -Times 0 -Exactly
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'stops the run when a collection stops with an error' {
            Mock Invoke-HeadStartHostCollection -ModuleName HeadStart {
                throw 'The ssh program was not found. Install the OpenSSH client and make sure ssh is on the PATH, then start the run again.'
            }

            { Invoke-Collection -HostFields $script:mixedHosts } | Should -Throw '*ssh program was not found*'
        }
    }

    Context 'several hosts at the same time (MaxParallelHosts 4)' {
        BeforeAll {
            # Ready hosts without a collector fail at once, inside their own runspace, without ssh.
            $script:parallelHosts = @(
                foreach ($number in 1..6) { New-HostField -Number $number -Os 'rocky' }
                New-HostField -Number 7 -Status 'LoginFailed'
            )
        }

        It 'returns every host in the order of the input, with the result of its own runspace' {
            $result = Invoke-Collection -HostFields $script:parallelHosts -MaxParallelHosts 4

            $hosts = $result.Output[0].Hosts
            $hosts.Address | Should -Be @(1..7 | ForEach-Object { 'host{0:d2}.example.test' -f $_ })
            $hosts[0..5].Status | Should -Be (@('CollectFailed') * 6)
            $hosts[3].Reason | Should -Be "HeadStart has no package collector for the operating system 'rocky' of 'host04.example.test'."
            [object]::ReferenceEquals($hosts[6], $result.Input[6]) | Should -BeTrue
            $result.Output[0].Packages.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
        }

        It 'shows the progress in the current runspace' {
            Invoke-Collection -HostFields $script:parallelHosts -MaxParallelHosts 4 | Out-Null

            Should -Invoke Write-Progress -ModuleName HeadStart -Times 7 -Exactly -ParameterFilter { -not $Completed }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '6 of 6 host(s) collected' }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Completed }
        }

        It 'stops the run when ssh is not installed' {
            $savedPath = $env:PATH
            try {
                # An empty folder as the whole PATH: no runspace can find ssh.
                $env:PATH = (New-Item -Path 'TestDrive:/empty-path' -ItemType Directory -Force).FullName
                $hostFields = @((New-HostField -Number 1), (New-HostField -Number 2))

                { Invoke-Collection -HostFields $hostFields -MaxParallelHosts 2 } | Should -Throw '*ssh program was not found*'
            } finally {
                $env:PATH = $savedPath
            }
        }
    }

    Context 'parameter validation' {
        It 'rejects an object that is not a HeadStart.Host' {
            {
                InModuleScope HeadStart {
                    $notAHost = [PSCustomObject]@{ Address = 'host01.example.test'; Status = 'Ready' }
                    Invoke-HeadStartCollection -InputObject @($notAHost) -MaxParallelHosts 1 -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'MismatchedPSTypeName*'
        }

        It 'rejects an empty host list' {
            {
                InModuleScope HeadStart {
                    Invoke-HeadStartCollection -InputObject @() -MaxParallelHosts 1 -ConnectTimeoutSeconds 5 -CommandTimeoutSeconds 60
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects <Name> = <Value>' -ForEach @(
            @{ Name = 'MaxParallelHosts'; Value = 0 }
            @{ Name = 'MaxParallelHosts'; Value = 65 }
            @{ Name = 'ConnectTimeoutSeconds'; Value = 0 }
            @{ Name = 'ConnectTimeoutSeconds'; Value = 61 }
            @{ Name = 'CommandTimeoutSeconds'; Value = 4 }
            @{ Name = 'CommandTimeoutSeconds'; Value = 601 }
        ) {
            {
                InModuleScope HeadStart -Parameters @{ Name = $Name; Value = $Value } {
                    param($Name, $Value)
                    $readyHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Os 'debian'
                    $settings = @{ MaxParallelHosts = 1; ConnectTimeoutSeconds = 5; CommandTimeoutSeconds = 60 }
                    $settings[$Name] = $Value
                    Invoke-HeadStartCollection -InputObject @($readyHost) @settings
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
