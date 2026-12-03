# Tests for New-HeadStartRunResult: the factory for HeadStart.RunResult objects.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'New-HeadStartRunResult' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds the parameters of a small, consistent run.
        .DESCRIPTION
            Two hosts: host01 is Ready and has one vulnerable package (libc6 from glibc) with one
            ranked finding and one Update action; host02 failed with PortUnreachable. The three
            data sources are Fresh. The objects reference each other as in a real run.
        .EXAMPLE
            $run = New-TestRun
            Returns a hashtable with the parameters for New-HeadStartRunResult.
        #>
        function script:New-TestRun {
            InModuleScope HeadStart {
                $start = [DateTimeOffset]::new(2026, 12, 3, 8, 0, 0, [TimeSpan]::Zero)
                $ready = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' `
                    -Os 'debian' -OsVersion '12' -Ecosystem 'Debian:12'
                $down = New-HeadStartHost -Address 'host02.example.test' -Port 2222 -User 'scanuser' `
                    -Status 'PortUnreachable' -Reason 'Port 2222 is closed.'
                $package = New-HeadStartPackage -TargetHost $ready -Name 'libc6' -Version '2.36-9' `
                    -SourceName 'glibc' -SourceVersion '2.36-9'
                $finding = New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' `
                    -OsvIds 'DSA-5514-1' -FixedVersion '2.36-9+deb12u3' -Cvss 7.8 -CvssVersion '3.1' -OnKev 'Yes' `
                    -Score 79.0 -Explanation 'CVSS 7.8 (v3.1), on the KEV list, running unknown.'
                $action = New-HeadStartAction -Findings $finding -TargetVersion '2.36-9+deb12u3'
                $sources = foreach ($name in @('OSV', 'NVD', 'KEV')) {
                    New-HeadStartSource -Name $name -Status 'Fresh' -RetrievedAt $start
                }

                @{
                    Start    = $start
                    End      = $start.AddMinutes(5)
                    Hosts    = @($ready, $down)
                    Packages = @($package)
                    Findings = @($finding)
                    Actions  = @($action)
                    Sources  = @($sources)
                }
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs New-HeadStartRunResult inside the module.
        .DESCRIPTION
            New-HeadStartRunResult is a private function, so it can only be called inside the module.
        .PARAMETER Parameters
            The parameters for New-HeadStartRunResult, as a hashtable for splatting.
        .EXAMPLE
            Invoke-NewRunResult -Parameters (New-TestRun)
            Returns the RunResult of the test run.
        #>
        function script:Invoke-NewRunResult {
            param([hashtable]$Parameters)

            InModuleScope HeadStart -Parameters @{ Splat = $Parameters } {
                param($Splat)
                New-HeadStartRunResult @Splat
            }
        }
    }

    Context 'with valid input' {
        It 'returns an object with PSTypeName HeadStart.RunResult' {
            $result = Invoke-NewRunResult -Parameters (New-TestRun)

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.RunResult'
        }

        It 'has exactly the fields of the HeadStart.RunResult contract, in order' {
            $result = Invoke-NewRunResult -Parameters (New-TestRun)

            $result.PSObject.Properties.Name -join ',' |
                Should -Be 'Start,End,HostsTotal,HostsScanned,Hosts,Packages,Findings,Actions,Sources'
        }

        It 'keeps the start and end of the run' {
            $run = New-TestRun

            $result = Invoke-NewRunResult -Parameters $run

            $result.Start | Should -Be $run.Start
            $result.End | Should -Be $run.End
        }

        It 'counts all hosts and the hosts with status Ready' {
            $result = Invoke-NewRunResult -Parameters (New-TestRun)

            $result.HostsTotal | Should -Be 2
            $result.HostsScanned | Should -Be 1
        }

        It 'stores <_> as a List' -ForEach @('Hosts', 'Packages', 'Findings', 'Actions', 'Sources') {
            $result = Invoke-NewRunResult -Parameters (New-TestRun)

            $result.$_.GetType().Name | Should -Be 'List`1'
        }

        It 'returns the address of every host through Hosts.Address' {
            $result = Invoke-NewRunResult -Parameters (New-TestRun)

            $result.Hosts.Address | Should -Be @('host01.example.test', 'host02.example.test')
        }

        It 'keeps references, not copies: a finding holds the same package object as Packages' {
            $result = Invoke-NewRunResult -Parameters (New-TestRun)

            [object]::ReferenceEquals($result.Findings[0].Package, $result.Packages[0]) | Should -BeTrue
            [object]::ReferenceEquals($result.Packages[0].Host, $result.Hosts[0]) | Should -BeTrue
        }

        It 'accepts a run in which every host failed and nothing was collected' {
            $run = New-TestRun
            $run.Hosts = @($run.Hosts[1])
            $run.Packages = @()
            $run.Findings = @()
            $run.Actions = @()
            $run.Sources = @()

            $result = Invoke-NewRunResult -Parameters $run

            $result.HostsTotal | Should -Be 1
            $result.HostsScanned | Should -Be 0
            $result.Packages.Count | Should -Be 0
            $result.Sources.Count | Should -Be 0
        }

        It 'accepts an action that holds several findings from several hosts' {
            $run = InModuleScope HeadStart {
                $start = [DateTimeOffset]::new(2026, 12, 3, 8, 0, 0, [TimeSpan]::Zero)
                $hosts = foreach ($address in @('host01.example.test', 'host02.example.test')) {
                    New-HeadStartHost -Address $address -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                }
                $packages = foreach ($runHost in $hosts) {
                    New-HeadStartPackage -TargetHost $runHost -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9'
                }
                $findings = foreach ($package in $packages) {
                    New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-4911' -OsvIds 'DSA-5514-1' `
                        -FixedVersion '2.36-9+deb12u3' -Score 79.0 -Explanation 'Test score.'
                }
                $action = New-HeadStartAction -Findings $findings -TargetVersion '2.36-9+deb12u3'
                @{ Start = $start; End = $start; Hosts = @($hosts); Packages = @($packages); Findings = @($findings); Actions = @($action); Sources = @() }
            }

            $result = Invoke-NewRunResult -Parameters $run

            $result.Actions[0].Findings.Count | Should -Be 2
            $result.HostsScanned | Should -Be 2
        }

        It 'accepts an end equal to the start' {
            $run = New-TestRun
            $run.End = $run.Start

            (Invoke-NewRunResult -Parameters $run).End | Should -Be $run.Start
        }
    }

    Context 'with invalid input' {
        It 'throws when the run ends before it starts' {
            $run = New-TestRun
            $run.End = $run.Start.AddSeconds(-1)

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage '*before Start*'
        }

        It 'rejects an empty host list' {
            $run = New-TestRun
            $run.Hosts = @()

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects $null for <_>' -ForEach @('Packages', 'Findings', 'Actions', 'Sources') {
            $run = New-TestRun
            $run[$_] = $null

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an object of the wrong type in <Field>' -ForEach @(
            @{ Field = 'Hosts'; Type = 'HeadStart.Host' }
            @{ Field = 'Packages'; Type = 'HeadStart.Package' }
            @{ Field = 'Findings'; Type = 'HeadStart.Finding' }
            @{ Field = 'Actions'; Type = 'HeadStart.Action' }
            @{ Field = 'Sources'; Type = 'HeadStart.Source' }
        ) {
            $run = New-TestRun
            $run[$Field] = @([PSCustomObject]@{ Name = 'not a standard object' })

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage "*$Type*"
        }

        It 'throws when a host still has status NotChecked' {
            $run = New-TestRun
            $unchecked = InModuleScope HeadStart {
                New-HeadStartHost -Address 'host03.example.test' -Port 22 -User 'scanuser'
            }
            $run.Hosts = @($run.Hosts) + $unchecked

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage '*host03.example.test*NotChecked*'
        }

        It 'throws when the same host object appears twice' {
            $run = New-TestRun
            $run.Hosts = @($run.Hosts[0], $run.Hosts[1], $run.Hosts[0])

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage '*host01.example.test*appears twice*'
        }

        It 'throws when a package belongs to a host that is not in Hosts' {
            $run = New-TestRun
            $run.Hosts = @($run.Hosts[1])

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage '*libc6*not in Hosts*'
        }

        It 'throws when a finding belongs to a package that is not in Packages' {
            $run = New-TestRun
            $run.Packages = @()

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage '*CVE-2023-4911*not in Packages*'
        }

        It 'throws when an action holds a finding that is not in Findings' {
            $run = New-TestRun
            $run.Findings = @()

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage '*glibc*not in Findings*'
        }

        It 'throws when two sources have the same name' {
            $run = New-TestRun
            $run.Sources = @($run.Sources) + $run.Sources[1]

            { Invoke-NewRunResult -Parameters $run } | Should -Throw -ExpectedMessage "*source 'NVD' appears twice*"
        }
    }
}
