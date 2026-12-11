# Tests for Invoke-HeadStartOsvMatching: turns the collected packages into findings with OSV.
# Invoke-HeadStartOsvQueryBatch and Get-HeadStartOsvRecordSet are mocked, so no network is used;
# the records are real OSV answers from tests/Fixtures/osv/ or small records written in the test.
# Grouping, reading the records, comparing versions and the factories run for real.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $script:fixtureDirectory = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/osv'
    $script:now = [datetime]::new(2026, 12, 11, 10, 0, 0, [DateTimeKind]::Utc)
    $script:hourAgo = $script:now.AddHours(-1)
    $script:dayAgo = $script:now.AddHours(-30)
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartOsvMatching' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: creates a HeadStart.Package on a test host.
        .DESCRIPTION
            Packages with the same address share one HeadStart.Host object, as after a collection.
        .PARAMETER Address
            The host address.
        .PARAMETER Ecosystem
            The OSV ecosystem of the host.
        .PARAMETER Name
            The binary package name.
        .PARAMETER SourceName
            The source package name.
        .PARAMETER SourceVersion
            The source version, also used as the binary version.
        .EXAMPLE
            New-TestPackage -Name 'libc6' -SourceName 'glibc' -SourceVersion '2.36-9'
            Returns the package libc6 on host01.example.test (Debian:12).
        #>
        function script:New-TestPackage {
            param(
                [string]$Address = 'host01.example.test',
                [string]$Ecosystem = 'Debian:12',
                [string]$Name,
                [string]$SourceName,
                [string]$SourceVersion
            )
            if (-not $script:testHosts.ContainsKey($Address)) {
                $hostArguments = @{ Address = $Address; Ecosystem = $Ecosystem }
                $script:testHosts[$Address] = InModuleScope HeadStart -Parameters $hostArguments {
                    param($Address, $Ecosystem)
                    $parts = $Ecosystem -split ':'
                    New-HeadStartHost -Address $Address -Port 22 -User 'scanuser' -Status 'Ready' -Os $parts[0].ToLowerInvariant() -OsVersion $parts[1] -Ecosystem $Ecosystem
                }
            }
            $packageArguments = @{ TargetHost = $script:testHosts[$Address]; Name = $Name; SourceName = $SourceName; SourceVersion = $SourceVersion }
            InModuleScope HeadStart -Parameters $packageArguments {
                param($TargetHost, $Name, $SourceName, $SourceVersion)
                New-HeadStartPackage -TargetHost $TargetHost -Name $Name -Version $SourceVersion -SourceName $SourceName -SourceVersion $SourceVersion
            }
        }

        <#
        .SYNOPSIS
            Test helper: sets the answer of the mocked querybatch for one source package.
        .DESCRIPTION
            Stores the status, IDs, time and reason the mock returns for every lookup key with
            this name, with or without the version.
        .PARAMETER Name
            The source package name.
        .PARAMETER VulnIds
            The IDs OSV lists.
        .PARAMETER Status
            Fresh, Stale or Failed.
        .PARAMETER RetrievedAt
            When the answer arrived.
        .PARAMETER Reason
            Why the key failed.
        .PARAMETER WithoutVersion
            Sets the answer of the question without the version.
        .EXAMPLE
            Set-Answer -Name 'glibc' -VulnIds 'DLA-4975-1'
            OSV lists DLA-4975-1 for glibc.
        #>
        function script:Set-Answer {
            param(
                [string]$Name,
                [string[]]$VulnIds = @(),
                [string]$Status = 'Fresh',
                [object]$RetrievedAt = $script:now,
                [string]$Reason,
                [switch]$WithoutVersion
            )
            $table = if ($WithoutVersion) { $script:versionless } else { $script:versioned }
            if ($Status -eq 'Failed') {
                $RetrievedAt = $null
            }
            $table[$Name] = @{ Status = $Status; VulnIds = $VulnIds; RetrievedAt = $RetrievedAt; Reason = $(if ($Reason) { $Reason } else { $null }) }
        }

        <#
        .SYNOPSIS
            Test helper: sets the record the mocked record set returns for one ID.
        .DESCRIPTION
            Reads the record from tests/Fixtures/osv/vuln-<Id>.json, or from the given JSON.
        .PARAMETER Id
            The record ID.
        .PARAMETER Json
            The JSON of a record written in the test, instead of a fixture.
        .PARAMETER Status
            Fresh, Stale or Failed.
        .PARAMETER RetrievedAt
            When the record arrived.
        .EXAMPLE
            Set-Record -Id 'DLA-4975-1'
            The record set returns the saved record DLA-4975-1.
        #>
        function script:Set-Record {
            param(
                [string]$Id,
                [string]$Json,
                [string]$Status = 'Fresh',
                [object]$RetrievedAt = $script:now
            )
            if ($Status -eq 'Failed') {
                $script:records[$Id] = @{ Id = $Id; Status = 'Failed'; RetrievedAt = $null; Record = $null; Reason = 'OSV could not give the record: timed out.' }
                return
            }
            if (-not $Json) {
                $Json = Get-Content -LiteralPath (Join-Path $script:fixtureDirectory "vuln-$Id.json") -Raw
            }
            $record = $Json | ConvertFrom-Json -AsHashtable -NoEnumerate
            $script:records[$Id] = @{ Id = $Id; Status = $Status; RetrievedAt = $RetrievedAt; Record = $record; Reason = $null }
        }

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartOsvMatching inside the module.
        .DESCRIPTION
            Uses fixed test settings for the OSV address, the batch size, the parallel requests
            and the HTTP requests.
        .PARAMETER Package
            The packages.
        .EXAMPLE
            Invoke-Matching -Package $packages
            Returns the findings and the OSV source for the packages.
        #>
        function script:Invoke-Matching {
            param([object[]]$Package)
            InModuleScope HeadStart -Parameters @{ Package = $Package } {
                param($Package)
                $settings = @{
                    ApiUrl              = 'https://osv.example.test'
                    BatchSize           = 500
                    MaxParallelRequests = 3
                    CachePath           = 'TestDrive:/cache'
                    CacheMaxAgeHours    = 24
                    TimeoutSeconds      = 30
                    MaxAttempts         = 4
                    RetryDelaySeconds   = 2
                    MaxRetryWaitSeconds = 120
                }
                Invoke-HeadStartOsvMatching -Package $Package @settings
            }
        }
    }

    BeforeEach {
        $script:testHosts = @{}
        $script:versioned = @{}
        $script:versionless = @{}
        $script:records = @{}

        # The answer of each lookup key comes from the table its test filled in. A switch that
        # was not passed is no variable here, so the mock asks $PesterBoundParameters (strict mode).
        Mock Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart {
            $table = if ($PesterBoundParameters.ContainsKey('WithoutVersion')) { $script:versionless } else { $script:versioned }
            $results = [System.Collections.Generic.List[hashtable]]::new()
            foreach ($key in $LookupKey) {
                $answer = $table[$key.Name]
                $results.Add(@{ Key = $key; Status = $answer.Status; RetrievedAt = $answer.RetrievedAt; VulnIds = [string[]]@($answer.VulnIds); Reason = $answer.Reason })
            }
            Write-Output -InputObject $results -NoEnumerate
        }

        Mock Get-HeadStartOsvRecordSet -ModuleName HeadStart {
            $set = [System.Collections.Generic.Dictionary[string, hashtable]]::new([StringComparer]::Ordinal)
            foreach ($item in $Id) {
                $set[$item] = $script:records[$item]
            }
            Write-Output -InputObject $set -NoEnumerate
        }
    }

    Context 'package versions with vulnerabilities' {
        BeforeEach {
            Set-Answer -Name 'glibc' -VulnIds 'DLA-4975-1', 'DEBIAN-CVE-2010-4756'
            Set-Record -Id 'DLA-4975-1'
            Set-Record -Id 'DEBIAN-CVE-2010-4756'
            $script:libc6 = New-TestPackage -Name 'libc6' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u14'
            $script:libcBin = New-TestPackage -Name 'libc-bin' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u14'
        }

        It 'creates one Vulnerable finding per CVE for each package of the version, in order' {
            $result = Invoke-Matching -Package $script:libc6, $script:libcBin

            $result.Findings.Count | Should -Be 10
            $expected = @('CVE-2026-115819', 'CVE-2026-121758', 'CVE-2026-126765', 'CVE-2026-136270', 'CVE-2010-4756')
            @($result.Findings | Select-Object -First 5 | ForEach-Object Cve) | Should -BeExactly $expected
            @($result.Findings | Select-Object -Last 5 | ForEach-Object Cve) | Should -BeExactly $expected
            @($result.Findings | ForEach-Object Status | Sort-Object -Unique) | Should -BeExactly @('Vulnerable')
        }

        It 'returns HeadStart.Finding objects that keep the package objects themselves' {
            $result = Invoke-Matching -Package $script:libc6, $script:libcBin

            $result.Findings | ForEach-Object { $_.PSObject.TypeNames | Should -Contain 'HeadStart.Finding' }
            [object]::ReferenceEquals($result.Findings[0].Package, $script:libc6) | Should -BeTrue
            [object]::ReferenceEquals($result.Findings[5].Package, $script:libcBin) | Should -BeTrue
        }

        It 'gives each finding its OSV record and the fixed version, or none when no fix is known' {
            $result = Invoke-Matching -Package $script:libc6

            $result.Findings[0].OsvIds | Should -BeExactly @('DLA-4975-1')
            $result.Findings[0].FixedVersion | Should -BeExactly '2.36-9+deb12u15'
            $result.Findings[4].OsvIds | Should -BeExactly @('DEBIAN-CVE-2010-4756')
            $result.Findings[4].FixedVersion | Should -BeNullOrEmpty
            $result.Findings[4].OnKev | Should -Be 'Unknown'
        }

        It 'looks a version up once, and each record once, for all hosts that have it' {
            $otherHost = New-TestPackage -Address 'host02.example.test' -Name 'libc6' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u14'

            $result = Invoke-Matching -Package $script:libc6, $script:libcBin, $otherHost

            $result.Findings.Count | Should -Be 15
            Should -Invoke Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { -not $PesterBoundParameters.ContainsKey('WithoutVersion') -and $LookupKey.Count -eq 1 }
            Should -Invoke Get-HeadStartOsvRecordSet -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Id.Count -eq 2 }
        }

        It 'takes the fixed version of the Ubuntu release of the host' {
            Set-Answer -Name 'util-linux' -VulnIds 'USN-9444-1'
            Set-Record -Id 'USN-9444-1'
            $package = New-TestPackage -Address 'host02.example.test' -Ecosystem 'Ubuntu:24.04:LTS' -Name 'util-linux' -SourceName 'util-linux' -SourceVersion '2.39.3-9ubuntu6.6'

            $result = Invoke-Matching -Package $package

            @($result.Findings | ForEach-Object Cve) | Should -BeExactly @('CVE-2026-76642', 'CVE-2026-78408')
            @($result.Findings | ForEach-Object FixedVersion | Sort-Object -Unique) | Should -BeExactly @('2.39.3-9ubuntu6.7')
        }

        It 'gives a record without a CVE one Vulnerable finding without a CVE' {
            Set-Answer -Name 'curl' -VulnIds 'DLA-4213-1'
            Set-Record -Id 'DLA-4213-1'
            $package = New-TestPackage -Address 'host03.example.test' -Ecosystem 'Debian:11' -Name 'curl' -SourceName 'curl' -SourceVersion '7.74.0-1.3+deb11u14'

            $result = Invoke-Matching -Package $package

            $result.Findings.Count | Should -Be 1
            $result.Findings[0].Status | Should -Be 'Vulnerable'
            $result.Findings[0].Cve | Should -BeNullOrEmpty
            $result.Findings[0].OsvIds | Should -BeExactly @('DLA-4213-1')
            $result.Findings[0].FixedVersion | Should -BeExactly '7.74.0-1.3+deb11u15'
        }

        It 'puts the records of one CVE in one finding, with the highest fixed version' {
            $entry = '{{"package":{{"ecosystem":"Debian:12","name":"demo"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}}{0}]}}]}}'
            Set-Answer -Name 'demo' -VulnIds 'TEST-A', 'TEST-B', 'TEST-C'
            Set-Record -Id 'TEST-A' -Json ('{{"id":"TEST-A","aliases":["CVE-2024-1234"],"affected":[{0}]}}' -f ($entry -f ',{"fixed":"1.0-5"}'))
            Set-Record -Id 'TEST-B' -Json ('{{"id":"TEST-B","upstream":["CVE-2024-1234"],"affected":[{0}]}}' -f ($entry -f ',{"fixed":"1.0-3"}'))
            Set-Record -Id 'TEST-C' -Json ('{{"id":"TEST-C","upstream":["CVE-2024-1234"],"affected":[{0}]}}' -f ($entry -f ''))
            $package = New-TestPackage -Name 'demo' -SourceName 'demo' -SourceVersion '1.0-2'

            $result = Invoke-Matching -Package $package

            $result.Findings.Count | Should -Be 1
            $result.Findings[0].Cve | Should -BeExactly 'CVE-2024-1234'
            $result.Findings[0].OsvIds | Should -BeExactly @('TEST-A', 'TEST-B', 'TEST-C')
            $result.Findings[0].FixedVersion | Should -BeExactly '1.0-5'
        }

        It 'reports a record that could not be fetched as Vulnerable without a CVE' {
            Set-Record -Id 'DLA-4975-1' -Status 'Failed'

            $result = Invoke-Matching -Package $script:libc6

            $result.Findings.Count | Should -Be 2
            $result.Findings[0].Status | Should -Be 'Vulnerable'
            $result.Findings[0].Cve | Should -BeNullOrEmpty
            $result.Findings[0].OsvIds | Should -BeExactly @('DLA-4975-1')
            $result.Findings[0].FixedVersion | Should -BeNullOrEmpty
            $result.Findings[1].Cve | Should -BeExactly 'CVE-2010-4756'
        }

        It 'does not ask OSV without the version when every version has a vulnerability' {
            $null = Invoke-Matching -Package $script:libc6

            Should -Invoke Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart -Times 0 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('WithoutVersion') }
        }
    }

    Context 'package versions without a vulnerability' {
        BeforeEach {
            $script:bash = New-TestPackage -Name 'bash' -SourceName 'bash' -SourceVersion '5.2.15-2'
            $script:baseFiles = New-TestPackage -Name 'base-files' -SourceName 'base-files' -SourceVersion '12.4+deb12u5'
            Set-Answer -Name 'bash'
            Set-Answer -Name 'base-files'
            Set-Answer -Name 'bash' -VulnIds 'DEBIAN-CVE-2022-3715' -WithoutVersion
            Set-Answer -Name 'base-files' -WithoutVersion
        }

        It 'gives no finding when OSV has records of the package, only not for this version' {
            $result = Invoke-Matching -Package $script:bash

            $result.Findings.Count | Should -Be 0
            Should -Invoke Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('WithoutVersion') -and $LookupKey.Count -eq 1 -and $LookupKey[0].Name -eq 'bash' }
        }

        It 'does not fetch the records found by the question without the version' {
            $null = Invoke-Matching -Package $script:bash

            Should -Invoke Get-HeadStartOsvRecordSet -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'gives a NotAssessed finding when OSV has no record of the package at all' {
            $result = Invoke-Matching -Package $script:bash, $script:baseFiles

            $result.Findings.Count | Should -Be 1
            [object]::ReferenceEquals($result.Findings[0].Package, $script:baseFiles) | Should -BeTrue
            $result.Findings[0].Status | Should -Be 'NotAssessed'
            $result.Findings[0].Explanation | Should -BeLike "OSV has no record of source package 'base-files' in Debian:12*never reported*does not track it*"
        }

        It 'gives a NotAssessed finding with the reason when OSV could not be asked about the version' {
            Set-Answer -Name 'base-files' -Status 'Failed' -Reason 'OSV could not be reached: timed out.'

            $result = Invoke-Matching -Package $script:baseFiles

            $result.Findings.Count | Should -Be 1
            $result.Findings[0].Status | Should -Be 'NotAssessed'
            $result.Findings[0].Explanation | Should -BeLike "OSV could not be asked about version 12.4+deb12u5 of source package 'base-files' in Debian:12: OSV could not be reached: timed out."
            Should -Invoke Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart -Times 0 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('WithoutVersion') }
        }

        It 'gives a NotAssessed finding with the reason when OSV could not be asked whether it knows the package' {
            Set-Answer -Name 'bash' -Status 'Failed' -Reason 'OSV could not be reached: timed out.' -WithoutVersion

            $result = Invoke-Matching -Package $script:bash

            $result.Findings.Count | Should -Be 1
            $result.Findings[0].Status | Should -Be 'NotAssessed'
            $result.Findings[0].Explanation | Should -BeLike "OSV lists no vulnerability for version 5.2.15-2 of source package 'bash' in Debian:12, but could not be asked whether it knows the package: OSV could not be reached: timed out."
        }

        It 'gives every package of a version that could not be assessed its own finding' {
            $otherHost = New-TestPackage -Address 'host02.example.test' -Name 'base-files' -SourceName 'base-files' -SourceVersion '12.4+deb12u5'

            $result = Invoke-Matching -Package $script:baseFiles, $otherHost

            $result.Findings.Count | Should -Be 2
            [object]::ReferenceEquals($result.Findings[1].Package, $otherHost) | Should -BeTrue
        }
    }

    Context 'the state of OSV' {
        BeforeEach {
            $script:libc6 = New-TestPackage -Name 'libc6' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u14'
            $script:bash = New-TestPackage -Name 'bash' -SourceName 'bash' -SourceVersion '5.2.15-2'
            Set-Answer -Name 'glibc' -VulnIds 'DLA-4975-1'
            Set-Answer -Name 'bash'
            Set-Answer -Name 'bash' -VulnIds 'DEBIAN-CVE-2022-3715' -WithoutVersion
            Set-Record -Id 'DLA-4975-1' -RetrievedAt $script:hourAgo
        }

        It 'is Fresh, with the time of the oldest answer used, when every answer is fresh' {
            $result = Invoke-Matching -Package $script:libc6, $script:bash

            $result.Source.PSObject.TypeNames | Should -Contain 'HeadStart.Source'
            $result.Source.Name | Should -Be 'OSV'
            $result.Source.Status | Should -Be 'Fresh'
            $result.Source.RetrievedAt | Should -Be ([DateTimeOffset]$script:hourAgo)
            $result.Source.Reason | Should -BeNullOrEmpty
        }

        It 'is Stale, with the oldest time, when <Case> came from an older saved answer' -ForEach @(
            @{ Case = 'a version answer' }
            @{ Case = 'an answer without the version' }
            @{ Case = 'a record' }
        ) {
            switch ($Case) {
                'a version answer' { Set-Answer -Name 'glibc' -VulnIds 'DLA-4975-1' -Status 'Stale' -RetrievedAt $script:dayAgo }
                'an answer without the version' { Set-Answer -Name 'bash' -VulnIds 'DEBIAN-CVE-2022-3715' -Status 'Stale' -RetrievedAt $script:dayAgo -WithoutVersion }
                'a record' { Set-Record -Id 'DLA-4975-1' -Status 'Stale' -RetrievedAt $script:dayAgo }
            }

            $result = Invoke-Matching -Package $script:libc6, $script:bash

            $result.Source.Status | Should -Be 'Stale'
            $result.Source.RetrievedAt | Should -Be ([DateTimeOffset]$script:dayAgo)
            $result.Source.Reason | Should -BeLike '*could not be reached*older saved answers*'
        }

        It 'stays Fresh when some versions failed and the answers used are fresh' {
            Set-Answer -Name 'bash' -Status 'Failed' -Reason 'OSV could not be reached: timed out.'

            $result = Invoke-Matching -Package $script:libc6, $script:bash

            $result.Source.Status | Should -Be 'Fresh'
            @($result.Findings | Where-Object Status -eq 'NotAssessed').Count | Should -Be 1
        }

        It 'is Unavailable with the reason when no version got an answer, and every package is NotAssessed' {
            Set-Answer -Name 'glibc' -Status 'Failed' -Reason 'OSV could not be reached: timed out.'
            Set-Answer -Name 'bash' -Status 'Failed' -Reason 'OSV could not be reached: timed out.'

            $result = Invoke-Matching -Package $script:libc6, $script:bash

            $result.Source.Status | Should -Be 'Unavailable'
            $result.Source.RetrievedAt | Should -BeNullOrEmpty
            $result.Source.Reason | Should -BeLike '*no package version*OSV could not be reached: timed out.'
            @($result.Findings | ForEach-Object Status) | Should -BeExactly @('NotAssessed', 'NotAssessed')
            Should -Invoke Get-HeadStartOsvRecordSet -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'asks OSV nothing and gives no source when there are no packages' {
            $result = Invoke-Matching -Package @()

            $result.Findings.Count | Should -Be 0
            $result.Source | Should -BeNullOrEmpty
            Should -Invoke Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart -Times 0 -Exactly
        }
    }

    Context 'settings and output' {
        BeforeEach {
            $script:libc6 = New-TestPackage -Name 'libc6' -SourceName 'glibc' -SourceVersion '2.36-9+deb12u14'
            $script:bash = New-TestPackage -Name 'bash' -SourceName 'bash' -SourceVersion '5.2.15-2'
            Set-Answer -Name 'glibc' -VulnIds 'DLA-4975-1'
            Set-Answer -Name 'bash'
            Set-Answer -Name 'bash' -VulnIds 'DEBIAN-CVE-2022-3715' -WithoutVersion
            Set-Record -Id 'DLA-4975-1'
        }

        It 'passes the OSV and request settings to both questions and to the record set' {
            $null = Invoke-Matching -Package $script:libc6, $script:bash

            $httpMatches = {
                $ApiUrl -eq 'https://osv.example.test/' -and $CachePath -eq 'TestDrive:/cache' -and $CacheMaxAgeHours -eq 24 -and
                $TimeoutSeconds -eq 30 -and $MaxAttempts -eq 4 -and $RetryDelaySeconds -eq 2 -and $MaxRetryWaitSeconds -eq 120
            }
            Should -Invoke Invoke-HeadStartOsvQueryBatch -ModuleName HeadStart -Times 2 -Exactly -ParameterFilter { $BatchSize -eq 500 -and (& $httpMatches) }
            Should -Invoke Get-HeadStartOsvRecordSet -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $MaxParallelRequests -eq 3 -and (& $httpMatches) }
        }

        It 'returns one hashtable with a List of findings and the source' {
            $output = @(Invoke-Matching -Package $script:libc6)

            $output.Count | Should -Be 1
            $output[0] | Should -BeOfType ([hashtable])
            @($output[0].Keys | Sort-Object) | Should -BeExactly @('Findings', 'Source')
            $output[0].Findings.GetType().Name | Should -Be 'List`1'
        }

        It 'refuses an object that is not a HeadStart.Package' {
            $notAPackage = [PSCustomObject]@{ Name = 'libc6'; SourceName = 'glibc'; SourceVersion = '2.36-9' }

            { Invoke-Matching -Package $notAPackage } | Should -Throw -ExpectedMessage '*HeadStart.Package*'
        }
    }
}
