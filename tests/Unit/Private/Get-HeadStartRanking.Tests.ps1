# Tests for Get-HeadStartRanking: the findings in order of priority. Every expected order was worked
# out by hand, with the sum of each score next to it.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartRanking' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one scored finding.
        .DESCRIPTION
            Without parameters: CVE-2023-4911 in package and source package glibc on host01,
            port 22, with score 50.
        .PARAMETER Score
            The score of the finding, or $null for a Vulnerable finding without a score.
        .PARAMETER Cve
            The CVE of the finding, or an empty text for a finding without a CVE.
        .PARAMETER SourceName
            The name of the source package.
        .PARAMETER Name
            The name of the binary package; the name of the source package by default.
        .PARAMETER Address
            The address of the host.
        .PARAMETER Port
            The port of the host.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .EXAMPLE
            Get-ScoredFinding -Score 79 -SourceName 'openssl'
            Returns a finding in openssl with score 79.
        #>
        function script:Get-ScoredFinding {
            param(
                [Nullable[double]]$Score = 50.0,
                [string]$Cve = 'CVE-2023-4911',
                [string]$SourceName = 'glibc',
                [string]$Name = $SourceName,
                [string]$Address = 'host01.example.test',
                [int]$Port = 22,
                [switch]$NotAssessed
            )

            $arguments = @{ Score = $Score; Cve = $Cve; SourceName = $SourceName; Name = $Name; Address = $Address; Port = $Port; NotAssessed = [bool]$NotAssessed }
            InModuleScope HeadStart -Parameters $arguments {
                param($Score, $Cve, $SourceName, $Name, $Address, $Port, $NotAssessed)

                $hostObject = New-HeadStartHost -Address $Address -Port $Port -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name $Name -Version '1.0-1' -SourceName $SourceName -SourceVersion '1.0-1'
                if ($NotAssessed) {
                    return New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                }
                $parameters = @{ Package = $package; Status = 'Vulnerable'; OsvIds = @('DSA-5514-1') }
                if ($Cve) {
                    $parameters['Cve'] = $Cve
                }
                if ($null -ne $Score) {
                    $parameters['Score'] = $Score
                    $parameters['Explanation'] = "Score $Score."
                }
                New-HeadStartFinding @parameters
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartRanking inside the module.
        .DESCRIPTION
            Returns the findings one by one, in the order of the ranking.
        .PARAMETER Finding
            The findings to rank.
        .EXAMPLE
            Invoke-Ranking -Finding @((Get-ScoredFinding -Score 10), (Get-ScoredFinding -Score 20))
            Returns the finding with score 20, then the one with score 10.
        #>
        function script:Invoke-Ranking {
            param([object[]]$Finding = @())

            InModuleScope HeadStart -Parameters @{ Finding = $Finding } {
                param($Finding)
                foreach ($item in (Get-HeadStartRanking -Finding $Finding)) {
                    $item
                }
            }
        }
    }

    Context 'the worked examples' {
        BeforeAll {
            <#
            .SYNOPSIS
                Test helper: scores the seven example findings with the given settings and ranks
                them, together with one NotAssessed finding.
            .DESCRIPTION
                The findings go in with the NotAssessed one first and the highest score last.
                Returns one text per finding: the package and its score.
            .PARAMETER Setting
                Settings that differ from the defaults, such as the weights.
            .EXAMPLE
                Get-ExampleRanking
                Returns the order with the default weights.
            #>
            function script:Get-ExampleRanking {
                param([hashtable]$Setting = @{})

                InModuleScope HeadStart -Parameters @{ Setting = $Setting } {
                    param($Setting)

                    $config = Import-HeadStartConfig -Override $Setting
                    $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                    $examples = @(
                        @{ Name = 'linux-libc-dev'; Cvss = $null; OnKev = 'No'; Running = 'No' }
                        @{ Name = 'sudo'; Cvss = 4.0; OnKev = 'Yes'; Running = 'No' }
                        @{ Name = 'apache2'; Cvss = 7.5; OnKev = 'No'; Running = 'Yes' }
                        @{ Name = 'nginx'; Cvss = 9.8; OnKev = 'No'; Running = 'Yes' }
                        @{ Name = 'openssh-client'; Cvss = 8.1; OnKev = 'Yes'; Running = 'No' }
                        @{ Name = 'libc6'; Cvss = 7.8; OnKev = 'Yes'; Running = 'Unknown' }
                        @{ Name = 'openssh-server'; Cvss = 8.1; OnKev = 'Yes'; Running = 'Yes' }
                    )

                    $findings = [System.Collections.Generic.List[psobject]]::new()
                    $unknown = New-HeadStartPackage -TargetHost $hostObject -Name 'local-tool' -Version '1.0' -SourceName 'local-tool' -SourceVersion '1.0'
                    $findings.Add((New-HeadStartFinding -Package $unknown -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'))
                    foreach ($example in $examples) {
                        $package = New-HeadStartPackage -TargetHost $hostObject -Name $example.Name -Version '1.0-1' -SourceName $example.Name -SourceVersion '1.0-1' -Running $example.Running
                        $parameters = @{ Package = $package; Status = 'Vulnerable'; Cve = 'CVE-2023-4911'; OsvIds = @('DSA-5514-1'); OnKev = $example.OnKev }
                        if ($null -ne $example.Cvss) {
                            $parameters['Cvss'] = $example.Cvss
                            $parameters['CvssVersion'] = '3.1'
                        }
                        $score = Get-HeadStartScore -Finding (New-HeadStartFinding @parameters) -Config $config
                        $findings.Add((New-HeadStartFinding @parameters -Score $score -Explanation 'Test.'))
                    }

                    foreach ($item in (Get-HeadStartRanking -Finding $findings)) {
                        "$($item.Package.Name) $($item.Score)"
                    }
                }
            }
        }

        It 'ranks them with the default weights as worked out by hand' {
            $expected = @(
                'openssh-server 90.5' # 40.5 + 30 + 20
                'libc6 79'            # 39 + 30 + 10
                'openssh-client 70.5' # 40.5 + 30 + 0
                'nginx 69'            # 49 + 0 + 20
                'apache2 57.5'        # 37.5 + 0 + 20
                'sudo 50'             # 20 + 30 + 0
                'linux-libc-dev 35'   # 35 (not scored) + 0 + 0
                'local-tool '         # not assessed
            )

            Get-ExampleRanking | Should -Be $expected
        }

        It 'moves an exploited CVE up when the KEV weight goes from 0.3 to 1.0' {
            $expected = @(
                'openssh-server 94.4' # (40.5 + 100 + 20) / 1.7
                'libc6 87.6'          # (39 + 100 + 10) / 1.7
                'openssh-client 82.6' # (40.5 + 100 + 0) / 1.7
                'sudo 70.6'           # (20 + 100 + 0) / 1.7
                'nginx 40.6'          # (49 + 0 + 20) / 1.7
                'apache2 33.8'        # (37.5 + 0 + 20) / 1.7
                'linux-libc-dev 20.6' # (35 + 0 + 0) / 1.7
                'local-tool '         # not assessed
            )

            Get-ExampleRanking -Setting @{ ScoreWeightKev = 1.0 } | Should -Be $expected
        }
    }

    Context 'the score' {
        It 'compares scores as numbers, highest first' {
            $findings = foreach ($score in 9.5, 100, 0, 10.5, 0.1, 99.9) {
                Get-ScoredFinding -Score $score
            }

            (Invoke-Ranking -Finding $findings).Score | Should -Be @(100, 99.9, 10.5, 9.5, 0.1, 0)
        }

        It 'ranks a score of 0 above a NotAssessed finding' {
            $result = Invoke-Ranking -Finding @((Get-ScoredFinding -NotAssessed), (Get-ScoredFinding -Score 0))

            $result.Status | Should -Be @('Vulnerable', 'NotAssessed')
        }
    }

    Context 'findings with the same score' {
        It 'orders them by CVE ID first' {
            $findings = @(
                Get-ScoredFinding -Cve 'CVE-2024-1000' -SourceName 'apt'
                Get-ScoredFinding -Cve 'CVE-2016-2781' -SourceName 'zlib'
                Get-ScoredFinding -Cve 'CVE-2023-4911' -SourceName 'glibc'
            )

            (Invoke-Ranking -Finding $findings).Cve | Should -Be @('CVE-2016-2781', 'CVE-2023-4911', 'CVE-2024-1000')
        }

        It 'puts a finding without a CVE before the ones with a CVE' {
            $findings = @((Get-ScoredFinding), (Get-ScoredFinding -Cve '' -SourceName 'zlib'))

            (Invoke-Ranking -Finding $findings).Package.SourceName | Should -Be @('zlib', 'glibc')
        }

        It 'then by source package, a short name before a longer one' {
            $findings = @(
                Get-ScoredFinding -SourceName 'openssl' -Address 'host01.example.test'
                Get-ScoredFinding -SourceName 'gcc-12' -Address 'host01.example.test'
                Get-ScoredFinding -SourceName 'gcc' -Address 'host02.example.test'
            )

            (Invoke-Ranking -Finding $findings).Package.SourceName | Should -Be @('gcc', 'gcc-12', 'openssl')
        }

        It 'then by host address' {
            $findings = @((Get-ScoredFinding -Address 'host02.example.test' -Port 22), (Get-ScoredFinding -Address 'host01.example.test' -Port 2222))

            # Per finding: an array has a method of its own with the name Address.
            $addresses = Invoke-Ranking -Finding $findings | ForEach-Object { $_.Package.Host.Address }

            $addresses | Should -Be @('host01.example.test', 'host02.example.test')
        }

        It 'then by port, as a number' {
            $findings = @((Get-ScoredFinding -Port 2222), (Get-ScoredFinding -Port 100), (Get-ScoredFinding -Port 22))

            (Invoke-Ranking -Finding $findings).Package.Host.Port | Should -Be @(22, 100, 2222)
        }

        It 'and keeps the order they were given in when all of that is the same' {
            $names = 1..30 | ForEach-Object { "openssh-part$(($_ * 7) % 31)" }
            $findings = foreach ($name in $names) {
                Get-ScoredFinding -SourceName 'openssh' -Name $name
            }

            (Invoke-Ranking -Finding $findings).Package.Name | Should -Be $names
        }

        It 'gives the same order whatever the language of the computer is (<Culture>)' -ForEach @(
            @{ Culture = 'en-US' }
            @{ Culture = 'nl-BE' }
            @{ Culture = 'da-DK' }
        ) {
            $findings = @((Get-ScoredFinding -Score 9.5 -SourceName 'zlib'), (Get-ScoredFinding -Score 10.5 -SourceName 'apt'), (Get-ScoredFinding -Score 9.5 -SourceName 'aalib'))
            $before = [cultureinfo]::CurrentCulture
            try {
                # In Danish, 'aa' is a letter that comes after 'z'.
                [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo($Culture)
                $result = Invoke-Ranking -Finding $findings
            } finally {
                [cultureinfo]::CurrentCulture = $before
            }

            $result.Package.SourceName | Should -Be @('apt', 'aalib', 'zlib')
        }
    }

    Context 'the output' {
        It 'puts the NotAssessed findings last, in the order they were given' {
            $findings = @(
                Get-ScoredFinding -NotAssessed -SourceName 'zlib'
                Get-ScoredFinding -Score 1
                Get-ScoredFinding -NotAssessed -SourceName 'apt'
                Get-ScoredFinding -Score 99
            )

            $result = Invoke-Ranking -Finding $findings

            $result.Status | Should -Be @('Vulnerable', 'Vulnerable', 'NotAssessed', 'NotAssessed')
            $result[2].Package.SourceName | Should -Be 'zlib'
            $result[3].Package.SourceName | Should -Be 'apt'
        }

        It 'returns a List with the same finding objects' {
            $finding = Get-ScoredFinding

            $result = InModuleScope HeadStart -Parameters @{ Finding = $finding } {
                param($Finding)
                $ranking = Get-HeadStartRanking -Finding $Finding
                @{ Ranking = $ranking }
            }

            $result.Ranking.GetType().Name | Should -Be 'List`1'
            $result.Ranking.Count | Should -Be 1
            $result.Ranking[0].PSObject.TypeNames[0] | Should -Be 'HeadStart.Finding'
            [object]::ReferenceEquals($result.Ranking[0], $finding) | Should -BeTrue
        }

        It 'returns an empty List without findings' {
            $result = InModuleScope HeadStart { @{ Ranking = (Get-HeadStartRanking -Finding @()) } }

            $null -eq $result.Ranking | Should -BeFalse
            $result.Ranking.Count | Should -Be 0
        }

        It 'does not change the order of the list it was given' {
            $findings = @((Get-ScoredFinding -Score 1), (Get-ScoredFinding -Score 2))

            $null = Invoke-Ranking -Finding $findings

            $findings.Score | Should -Be @(1, 2)
        }
    }

    Context 'parameter validation' {
        It 'refuses a Vulnerable finding without a score, instead of ranking it last' {
            { Invoke-Ranking -Finding @((Get-ScoredFinding), (Get-ScoredFinding -Score $null)) } |
                Should -Throw -ExpectedMessage '*Vulnerable finding has no score*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            { Invoke-Ranking -Finding @([PSCustomObject]@{ Status = 'Vulnerable'; Score = 50 }) } |
                Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses findings of $null' {
            { InModuleScope HeadStart { Get-HeadStartRanking -Finding $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
