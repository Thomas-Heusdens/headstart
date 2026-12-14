# Tests for Invoke-HeadStartEnrichment: adds the CVSS score, the KEV status, the score and the
# explanation to the findings. The vault, the NVD and the KEV catalog are mocked; the scoring is real.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartEnrichment' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one finding in libc6 on a test host.
        .DESCRIPTION
            Without parameters: CVE-2023-4911, Vulnerable, with the fixed version 2.36-9+deb12u3,
            as Invoke-HeadStartOsvMatching returns it.
        .PARAMETER Cve
            The CVE of the finding, or an empty text for a finding without a CVE.
        .PARAMETER Address
            The address of the host.
        .PARAMETER Running
            The Running value of the package.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .EXAMPLE
            Get-TestFinding -Cve 'CVE-2016-2781' -Running 'Yes'
            Returns a Vulnerable finding in a package that runs a service.
        #>
        function script:Get-TestFinding {
            param(
                [string]$Cve = 'CVE-2023-4911',
                [string]$Address = 'host01.example.test',
                [string]$Running = 'Unknown',
                [switch]$NotAssessed
            )

            InModuleScope HeadStart -Parameters @{ Cve = $Cve; Address = $Address; Running = $Running; NotAssessed = [bool]$NotAssessed } {
                param($Cve, $Address, $Running, $NotAssessed)

                $hostObject = New-HeadStartHost -Address $Address -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9' -Running $Running
                if ($NotAssessed) {
                    return New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                }
                $parameters = @{ Package = $package; Status = 'Vulnerable'; OsvIds = @('DSA-5514-1', 'DEBIAN-CVE-2023-4911'); FixedVersion = '2.36-9+deb12u3' }
                if ($Cve) {
                    $parameters['Cve'] = $Cve
                }
                New-HeadStartFinding @parameters
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartEnrichment inside the module.
        .DESCRIPTION
            The configuration has the defaults, with the given settings.
        .PARAMETER Finding
            The findings to enrich.
        .PARAMETER Setting
            Settings that differ from the defaults.
        .EXAMPLE
            Invoke-Enrichment -Finding (Get-TestFinding)
            Returns the hashtable with Findings and Sources.
        #>
        function script:Invoke-Enrichment {
            param([object[]]$Finding = @(), [hashtable]$Setting = @{})

            InModuleScope HeadStart -Parameters @{ Finding = $Finding; Setting = $Setting } {
                param($Finding, $Setting)
                Invoke-HeadStartEnrichment -Finding $Finding -Config (Import-HeadStartConfig -Override $Setting)
            }
        }

        $script:sources = InModuleScope HeadStart {
            $now = [datetime]::UtcNow
            @{
                Nvd            = New-HeadStartSource -Name 'NVD' -Status 'Fresh' -RetrievedAt $now
                NvdUnavailable = New-HeadStartSource -Name 'NVD' -Status 'Unavailable' -Reason 'No CVE could be looked up in the NVD: timeout'
                Kev            = New-HeadStartSource -Name 'KEV' -Status 'Fresh' -RetrievedAt $now
                KevUnavailable = New-HeadStartSource -Name 'KEV' -Status 'Unavailable' -Reason 'The CISA KEV catalog could not be downloaded: timeout'
            }
        }
    }

    BeforeEach {
        # What the mocked NVD knows. A CVE that is not here has no CVSS score.
        $script:nvdFields = @{
            'CVE-2023-4911' = @{ Cvss = 7.8; CvssVersion = '3.1'; CvssSource = 'Primary' }
            'CVE-2016-2781' = @{ Cvss = 4.6; CvssVersion = '3.1'; CvssSource = 'Secondary'; PrimaryCvss = 6.5; PrimaryCvssVersion = '3.0' }
        }

        Mock -ModuleName HeadStart Get-HeadStartNvdAccess { @{ ApiKey = $null; MinimumIntervalMilliseconds = 6000 } }
        Mock -ModuleName HeadStart Get-HeadStartNvdCvss {
            $scores = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)
            foreach ($id in $CveId) {
                $scores[$id] = @{
                    Id = $id; Status = 'Fresh'; RetrievedAt = [datetime]::UtcNow; Cvss = $null; CvssVersion = $null
                    CvssSource = $null; PrimaryCvss = $null; PrimaryCvssVersion = $null; Reason = $null
                }
                if ($script:nvdFields.ContainsKey($id)) {
                    foreach ($name in $script:nvdFields[$id].Keys) {
                        $scores[$id][$name] = $script:nvdFields[$id][$name]
                    }
                }
            }
            @{ Scores = $scores; Source = $script:sources.Nvd }
        }
        Mock -ModuleName HeadStart Get-HeadStartKevCatalog {
            @{ CveIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@('CVE-2023-4911')); Source = $script:sources.Kev }
        }
    }

    Context 'a Vulnerable finding with a CVE' {
        It 'returns a HeadStart.Finding with the CVSS score, the KEV status, the score and the explanation' {
            $result = Invoke-Enrichment -Finding (Get-TestFinding)

            $result.Findings | Should -HaveCount 1
            $enriched = $result.Findings[0]
            $enriched.PSObject.TypeNames[0] | Should -Be 'HeadStart.Finding'
            $enriched.Cvss | Should -Be 7.8
            $enriched.CvssVersion | Should -Be '3.1'
            $enriched.OnKev | Should -Be 'Yes'
            $enriched.Score | Should -Be 79.0
            $enriched.Explanation | Should -BeExactly 'Score 79.0. CVSS 7.8 (v3.1). On the CISA KEV catalog: actively exploited. Not known whether the package runs a service (counts half).'
        }

        It 'keeps the package, the CVE, the OSV records and the fixed version' {
            $finding = Get-TestFinding

            $enriched = (Invoke-Enrichment -Finding $finding).Findings[0]

            [object]::ReferenceEquals($enriched.Package, $finding.Package) | Should -BeTrue
            $enriched.Status | Should -Be 'Vulnerable'
            $enriched.Cve | Should -Be 'CVE-2023-4911'
            $enriched.OsvIds -join ',' | Should -Be 'DSA-5514-1,DEBIAN-CVE-2023-4911'
            $enriched.FixedVersion | Should -Be '2.36-9+deb12u3'
        }

        It 'does not change the finding it was given' {
            $finding = Get-TestFinding

            $null = Invoke-Enrichment -Finding $finding

            $finding.Cvss | Should -BeNullOrEmpty
            $finding.OnKev | Should -Be 'Unknown'
            $finding.Score | Should -BeNullOrEmpty
            $finding.Explanation | Should -BeNullOrEmpty
        }

        It 'sets OnKev No for a CVE that is not on the catalog, and passes the primary score to the explanation' {
            $enriched = (Invoke-Enrichment -Finding (Get-TestFinding -Cve 'CVE-2016-2781' -Running 'No')).Findings[0]

            $enriched.OnKev | Should -Be 'No'
            $enriched.Score | Should -Be 23.0
            $enriched.Explanation | Should -BeExactly 'Score 23.0. CVSS 4.6 (v3.1, from a secondary source; the primary source gives 6.5 in v3.0). Not on the CISA KEV catalog. Does not run a service.'
        }

        It 'keeps a CVSS score of 0.0 as a score' {
            $script:nvdFields['CVE-2016-2781'] = @{ Cvss = 0.0; CvssVersion = '3.1'; CvssSource = 'Primary' }

            $enriched = (Invoke-Enrichment -Finding (Get-TestFinding -Cve 'CVE-2016-2781' -Running 'No')).Findings[0]

            $enriched.Cvss | Should -Be 0.0
            $null -eq $enriched.Cvss | Should -BeFalse
            $enriched.Score | Should -Be 0.0
        }

        It 'leaves the CVSS score empty when the NVD has none, and ranks with the assumed one' {
            $enriched = (Invoke-Enrichment -Finding (Get-TestFinding -Cve 'CVE-2099-999999' -Running 'No')).Findings[0]

            $null -eq $enriched.Cvss | Should -BeTrue
            $enriched.CvssVersion | Should -BeNullOrEmpty
            $enriched.Score | Should -Be 35.0
            $enriched.Explanation | Should -BeLike '*Not scored: no CVSS score in the NVD, ranked as CVSS 7.0.*'
        }

        It 'scores the same CVE per package: <Running> gives <Expected>' -ForEach @(
            @{ Running = 'Yes'; Expected = 89.0 }
            @{ Running = 'No'; Expected = 69.0 }
        ) {
            $result = Invoke-Enrichment -Finding @((Get-TestFinding), (Get-TestFinding -Address 'host02.example.test' -Running $Running))

            $result.Findings[0].Score | Should -Be 79.0
            $result.Findings[1].Score | Should -Be $Expected
            $result.Findings[1].Package.Host.Address | Should -Be 'host02.example.test'
        }
    }

    Context 'when a source is not available' {
        It 'says that the NVD could not be reached and still scores the finding' {
            Mock -ModuleName HeadStart Get-HeadStartNvdCvss {
                $scores = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)
                foreach ($id in $CveId) {
                    $scores[$id] = @{
                        Id = $id; Status = 'Failed'; RetrievedAt = $null; Cvss = $null; CvssVersion = $null
                        CvssSource = $null; PrimaryCvss = $null; PrimaryCvssVersion = $null; Reason = 'The NVD could not be asked: timeout'
                    }
                }
                @{ Scores = $scores; Source = $script:sources.NvdUnavailable }
            }

            $result = Invoke-Enrichment -Finding (Get-TestFinding)

            $result.Findings[0].OnKev | Should -Be 'Yes'
            $result.Findings[0].Score | Should -Be 75.0
            $result.Findings[0].Explanation | Should -BeLike '*Not scored: the NVD could not be reached, ranked as CVSS 7.0.*'
            $result.Sources.Where({ $_.Name -eq 'NVD' }).Status | Should -Be 'Unavailable'
        }

        It 'sets OnKev Unknown, never No, when the KEV catalog is not known' {
            Mock -ModuleName HeadStart Get-HeadStartKevCatalog { @{ CveIds = $null; Source = $script:sources.KevUnavailable } }

            $result = Invoke-Enrichment -Finding (Get-TestFinding)

            $result.Findings[0].OnKev | Should -Be 'Unknown'
            $result.Findings[0].Score | Should -Be 64.0
            $result.Findings[0].Explanation | Should -BeLike '*KEV not checked (counts half).*'
            $result.Sources.Where({ $_.Name -eq 'KEV' }).Status | Should -Be 'Unavailable'
        }

        It 'sets OnKev No when the KEV catalog is known and empty' {
            Mock -ModuleName HeadStart Get-HeadStartKevCatalog { @{ CveIds = [System.Collections.Generic.HashSet[string]]::new(); Source = $script:sources.Kev } }

            (Invoke-Enrichment -Finding (Get-TestFinding)).Findings[0].OnKev | Should -Be 'No'
        }
    }

    Context 'the other findings' {
        It 'scores a finding without a CVE, with KEV Unknown' {
            $result = Invoke-Enrichment -Finding @((Get-TestFinding -Cve ''), (Get-TestFinding))

            $result.Findings[0].Cve | Should -BeNullOrEmpty
            $result.Findings[0].OnKev | Should -Be 'Unknown'
            $result.Findings[0].Score | Should -Be 60.0
            $result.Findings[0].Explanation | Should -BeLike '*Not scored: no CVE ID, ranked as CVSS 7.0.*'
            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdCvss -Times 1 -Exactly -ParameterFilter { $CveId.Count -eq 1 -and $CveId[0] -eq 'CVE-2023-4911' }
        }

        It 'passes a NotAssessed finding on as it is, without a score' {
            $finding = Get-TestFinding -NotAssessed

            $result = Invoke-Enrichment -Finding @($finding, (Get-TestFinding))

            [object]::ReferenceEquals($result.Findings[0], $finding) | Should -BeTrue
            $null -eq $result.Findings[0].Score | Should -BeTrue
        }

        It 'returns the findings in the order it was given' {
            $findings = @(
                Get-TestFinding -Cve 'CVE-2016-2781'
                Get-TestFinding -NotAssessed
                Get-TestFinding -Cve ''
                Get-TestFinding
            )

            $result = Invoke-Enrichment -Finding $findings

            ($result.Findings | ForEach-Object { '{0}:{1}' -f $_.Status, $_.Cve }) -join ' ' |
                Should -Be 'Vulnerable:CVE-2016-2781 NotAssessed: Vulnerable: Vulnerable:CVE-2023-4911'
        }
    }

    Context 'the requests' {
        It 'asks about each CVE once, with the settings' {
            $findings = @((Get-TestFinding), (Get-TestFinding -Address 'host02.example.test'), (Get-TestFinding -Cve 'CVE-2016-2781'))
            $setting = @{
                NvdApiUrl = 'https://nvd.example.test'; NvdBatchSize = 50; KevCatalogUrl = 'https://kev.example.test/kev.json'
                CachePath = 'other'; CacheMaxAgeHours = 12; HttpTimeoutSeconds = 11; HttpMaxAttempts = 3; HttpRetryDelaySeconds = 5; HttpMaxRetryWaitSeconds = 60
            }

            $null = Invoke-Enrichment -Finding $findings -Setting $setting

            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdCvss -Times 1 -Exactly
            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdCvss -Times 1 -Exactly -ParameterFilter {
                ($CveId | Sort-Object) -join ',' -eq 'CVE-2016-2781,CVE-2023-4911' -and $ApiUrl -eq 'https://nvd.example.test/' -and $BatchSize -eq 50 -and
                $MinimumIntervalMilliseconds -eq 6000 -and $CachePath -eq 'other' -and $CacheMaxAgeHours -eq 12 -and $TimeoutSeconds -eq 11 -and
                $MaxAttempts -eq 3 -and $RetryDelaySeconds -eq 5 -and $MaxRetryWaitSeconds -eq 60
            }
            Should -Invoke -ModuleName HeadStart Get-HeadStartKevCatalog -Times 1 -Exactly
            Should -Invoke -ModuleName HeadStart Get-HeadStartKevCatalog -Times 1 -Exactly -ParameterFilter {
                $Url -eq 'https://kev.example.test/kev.json' -and $CachePath -eq 'other' -and $CacheMaxAgeHours -eq 12 -and $TimeoutSeconds -eq 11 -and
                $MaxAttempts -eq 3 -and $RetryDelaySeconds -eq 5 -and $MaxRetryWaitSeconds -eq 60
            }
        }

        It 'asks the vault with the name and the gaps from the settings' {
            $null = Invoke-Enrichment -Finding (Get-TestFinding) -Setting @{ NvdApiKeySecretName = 'OtherName'; NvdIntervalMilliseconds = 7000; NvdApiKeyIntervalMilliseconds = 700 }

            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdAccess -Times 1 -Exactly -ParameterFilter {
                $SecretName -eq 'OtherName' -and $IntervalMilliseconds -eq 7000 -and $ApiKeyIntervalMilliseconds -eq 700
            }
        }

        It 'passes the API key on as a SecureString when there is one' {
            $script:testKey = [System.Security.SecureString]::new()
            $script:testKey.AppendChar('x')
            Mock -ModuleName HeadStart Get-HeadStartNvdAccess { @{ ApiKey = $script:testKey; MinimumIntervalMilliseconds = 600 } }

            $null = Invoke-Enrichment -Finding (Get-TestFinding)

            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdCvss -Times 1 -Exactly -ParameterFilter {
                [object]::ReferenceEquals($ApiKey, $script:testKey) -and $MinimumIntervalMilliseconds -eq 600
            }
        }

        It 'leaves the API key out when there is none' {
            $null = Invoke-Enrichment -Finding (Get-TestFinding)

            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdCvss -Times 1 -Exactly -ParameterFilter { -not $PesterBoundParameters.ContainsKey('ApiKey') }
        }

        It 'returns the state of the NVD and of KEV, in that order' {
            $result = Invoke-Enrichment -Finding (Get-TestFinding)

            $result.Sources | Should -HaveCount 2
            $result.Sources.Name -join ',' | Should -Be 'NVD,KEV'
            $result.Sources[0].PSObject.TypeNames[0] | Should -Be 'HeadStart.Source'
        }

        It 'does not read the vault or ask a source for <Name>' -ForEach @(
            @{ Name = 'no findings'; Kind = 'None'; Count = 0 }
            @{ Name = 'only a NotAssessed finding'; Kind = 'NotAssessed'; Count = 1 }
            @{ Name = 'only a finding without a CVE'; Kind = 'WithoutCve'; Count = 1 }
        ) {
            $findings = @(
                switch ($Kind) {
                    'NotAssessed' { Get-TestFinding -NotAssessed }
                    'WithoutCve' { Get-TestFinding -Cve '' }
                }
            )

            $result = Invoke-Enrichment -Finding $findings

            $result.Findings.Count | Should -Be $Count
            $result.Sources.Count | Should -Be 0
            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdAccess -Times 0 -Exactly
            Should -Invoke -ModuleName HeadStart Get-HeadStartNvdCvss -Times 0 -Exactly
            Should -Invoke -ModuleName HeadStart Get-HeadStartKevCatalog -Times 0 -Exactly
        }
    }

    Context 'parameter validation' {
        It 'refuses an object that is not a HeadStart.Finding' {
            { Invoke-Enrichment -Finding @([PSCustomObject]@{ Status = 'Vulnerable'; Cve = 'CVE-2023-4911' }) } |
                Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses findings of $null' {
            {
                InModuleScope HeadStart { Invoke-HeadStartEnrichment -Finding $null -Config (Import-HeadStartConfig) }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses a configuration that is not a HeadStart.Config' {
            {
                InModuleScope HeadStart { Invoke-HeadStartEnrichment -Finding @() -Config ([PSCustomObject]@{ AssumedCvss = 7.0 }) }
            } | Should -Throw -ExpectedMessage '*HeadStart.Config*'
        }
    }
}
