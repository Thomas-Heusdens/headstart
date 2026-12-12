# Tests for Get-HeadStartScoreExplanation: the plain-language text that says why a finding has its
# score. Each test compares the whole text, so a change to one sentence always changes a test.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartScoreExplanation' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds the NVD result of one CVE, in the form Get-HeadStartNvdCvss
            returns it.
        .DESCRIPTION
            Without parameters, the NVD answered but has no CVSS score for the CVE.
        .PARAMETER Values
            The fields that differ, for example Cvss and CvssVersion.
        .EXAMPLE
            New-NvdScore -Values @{ Cvss = 7.8; CvssVersion = '3.1'; CvssSource = 'Primary' }
            Returns the result of a CVE with a primary CVSS 3.1 score of 7.8.
        #>
        function script:New-NvdScore {
            param([hashtable]$Values = @{})

            $nvdScore = @{
                Id = 'CVE-2023-4911'; Status = 'Fresh'; RetrievedAt = [datetime]::UtcNow; Cvss = $null; CvssVersion = $null
                CvssSource = $null; PrimaryCvss = $null; PrimaryCvssVersion = $null; Reason = $null
            }
            foreach ($key in $Values.Keys) {
                $nvdScore[$key] = $Values[$key]
            }
            $nvdScore
        }

        <#
        .SYNOPSIS
            Test helper: builds one finding and runs Get-HeadStartScoreExplanation on it.
        .DESCRIPTION
            The finding is CVE-2023-4911 in libc6 on host01, Vulnerable, with the CVSS score of
            the NVD result unless another one is given. Returns everything the function wrote to
            the output.
        .PARAMETER NvdScore
            The NVD result, or $null to leave the parameter out.
        .PARAMETER Score
            The score of the finding.
        .PARAMETER OnKev
            The OnKev value of the finding.
        .PARAMETER Running
            The Running value of the package.
        .PARAMETER Setting
            Settings that differ from the defaults.
        .PARAMETER WithoutCve
            Builds a finding without a CVE.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding instead.
        .PARAMETER FindingField
            Fields of the finding that get another value after it was made.
        .EXAMPLE
            Invoke-Explanation -NvdScore (New-NvdScore) -Score 35
            Returns the explanation of a finding without a CVSS score.
        #>
        function script:Invoke-Explanation {
            param(
                [hashtable]$NvdScore = $null,
                [double]$Score = 79.0,
                [string]$OnKev = 'No',
                [string]$Running = 'No',
                [hashtable]$Setting = @{},
                [switch]$WithoutCve,
                [switch]$NotAssessed,
                [hashtable]$FindingField = @{}
            )

            $arguments = @{
                NvdScore = $NvdScore; Score = $Score; OnKev = $OnKev; Running = $Running; Setting = $Setting
                WithoutCve = [bool]$WithoutCve; NotAssessed = [bool]$NotAssessed; FindingField = $FindingField
            }
            InModuleScope HeadStart -Parameters $arguments {
                param($NvdScore, $Score, $OnKev, $Running, $Setting, $WithoutCve, $NotAssessed, $FindingField)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libc6' -Version '2.36-9' -SourceName 'glibc' -SourceVersion '2.36-9' -Running $Running
                if ($NotAssessed) {
                    $finding = New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation 'Package unknown to OSV.'
                } else {
                    $parameters = @{ Package = $package; Status = 'Vulnerable'; OsvIds = @('DSA-5514-1'); OnKev = $OnKev }
                    if (-not $WithoutCve) {
                        $parameters['Cve'] = 'CVE-2023-4911'
                    }
                    if ($null -ne $NvdScore -and $null -ne $NvdScore.Cvss) {
                        $parameters['Cvss'] = $NvdScore.Cvss
                        $parameters['CvssVersion'] = $NvdScore.CvssVersion
                    }
                    $finding = New-HeadStartFinding @parameters
                }
                foreach ($name in $FindingField.Keys) {
                    $finding.$name = $FindingField[$name]
                }

                $nvd = @{}
                if ($null -ne $NvdScore) {
                    $nvd['NvdScore'] = $NvdScore
                }
                @(Get-HeadStartScoreExplanation -Finding $finding -Config (Import-HeadStartConfig -Override $Setting) -Score $Score @nvd)
            }
        }
    }

    Context 'a finding with a CVSS score' {
        BeforeAll {
            $script:primary = New-NvdScore -Values @{ Cvss = 7.8; CvssVersion = '3.1'; CvssSource = 'Primary' }
        }

        It 'returns one text with the score and the reason of every factor' {
            $result = Invoke-Explanation -NvdScore $script:primary -Score 79 -OnKev 'Yes' -Running 'Unknown'

            $result | Should -HaveCount 1
            $result | Should -BeOfType [string]
            $result | Should -BeExactly 'Score 79.0. CVSS 7.8 (v3.1). On the CISA KEV catalog: actively exploited. Not known whether the package runs a service (counts half).'
        }

        It 'says <Expected> for OnKev <OnKev>' -ForEach @(
            @{ OnKev = 'Yes'; Expected = 'On the CISA KEV catalog: actively exploited.' }
            @{ OnKev = 'No'; Expected = 'Not on the CISA KEV catalog.' }
            @{ OnKev = 'Unknown'; Expected = 'KEV not checked (counts half).' }
        ) {
            $result = Invoke-Explanation -NvdScore $script:primary -Score 50 -OnKev $OnKev

            $result | Should -BeExactly "Score 50.0. CVSS 7.8 (v3.1). $Expected Does not run a service."
        }

        It 'says <Expected> for Running <Running>' -ForEach @(
            @{ Running = 'Yes'; Expected = 'Runs a service.' }
            @{ Running = 'No'; Expected = 'Does not run a service.' }
            @{ Running = 'Unknown'; Expected = 'Not known whether the package runs a service (counts half).' }
        ) {
            $result = Invoke-Explanation -NvdScore $script:primary -Score 50 -Running $Running

            $result | Should -BeExactly "Score 50.0. CVSS 7.8 (v3.1). Not on the CISA KEV catalog. $Expected"
        }

        It 'names a secondary source' {
            $nvdScore = New-NvdScore -Values @{ Cvss = 5.5; CvssVersion = '3.1'; CvssSource = 'Secondary' }

            $result = Invoke-Explanation -NvdScore $nvdScore -Score 27.5

            $result | Should -BeExactly 'Score 27.5. CVSS 5.5 (v3.1, from a secondary source). Not on the CISA KEV catalog. Does not run a service.'
        }

        It 'shows the score of the primary source next to a secondary one' {
            $nvdScore = New-NvdScore -Values @{ Cvss = 4.6; CvssVersion = '3.1'; CvssSource = 'Secondary'; PrimaryCvss = 6.5; PrimaryCvssVersion = '3.0' }

            $result = Invoke-Explanation -NvdScore $nvdScore -Score 23

            $result | Should -BeExactly 'Score 23.0. CVSS 4.6 (v3.1, from a secondary source; the primary source gives 6.5 in v3.0). Not on the CISA KEV catalog. Does not run a service.'
        }

        It 'shows CVSS 0.0 as a score, not as missing' {
            $nvdScore = New-NvdScore -Values @{ Cvss = 0.0; CvssVersion = '3.1'; CvssSource = 'Primary' }

            $result = Invoke-Explanation -NvdScore $nvdScore -Score 0

            $result | Should -BeExactly 'Score 0.0. CVSS 0.0 (v3.1). Not on the CISA KEV catalog. Does not run a service.'
        }

        It 'writes numbers with a point on a computer that uses a comma' {
            $before = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo('nl-BE')
                $result = Invoke-Explanation -NvdScore $script:primary -Score 57.5
            } finally {
                [cultureinfo]::CurrentCulture = $before
            }

            $result | Should -BeLike 'Score 57.5. CVSS 7.8 (v3.1).*'
        }
    }

    Context 'a finding without a CVSS score' {
        It 'says that the NVD has no score' {
            $result = Invoke-Explanation -NvdScore (New-NvdScore) -Score 35

            $result | Should -BeExactly 'Score 35.0. Not scored: no CVSS score in the NVD, ranked as CVSS 7.0. Not on the CISA KEV catalog. Does not run a service.'
        }

        It 'says that the NVD could not be reached' {
            $nvdScore = New-NvdScore -Values @{ Status = 'Failed'; RetrievedAt = $null; Reason = 'The NVD could not be asked: timeout' }

            $result = Invoke-Explanation -NvdScore $nvdScore -Score 35

            $result | Should -BeExactly 'Score 35.0. Not scored: the NVD could not be reached, ranked as CVSS 7.0. Not on the CISA KEV catalog. Does not run a service.'
        }

        It 'says that there is no CVE ID, without an NVD result' {
            $result = Invoke-Explanation -WithoutCve -Score 60 -OnKev 'Unknown' -Running 'Unknown'

            $result | Should -BeExactly 'Score 60.0. Not scored: no CVE ID, ranked as CVSS 7.0. KEV not checked (counts half). Not known whether the package runs a service (counts half).'
        }

        It 'shows the assumed CVSS <Value> from the configuration as <Text>' -ForEach @(
            @{ Value = 5; Text = '5.0' }
            @{ Value = 6.55; Text = '6.55' }
        ) {
            $result = Invoke-Explanation -NvdScore (New-NvdScore) -Score 25 -Setting @{ AssumedCvss = $Value }

            $result | Should -BeLike "*ranked as CVSS $Text. Not on*"
        }
    }

    Context 'input that does not belong together' {
        It 'refuses a finding with a CVE but without an NVD result, instead of guessing why it is not scored' {
            { Invoke-Explanation } |
                Should -Throw -ExpectedMessage '*CVE-2023-4911*needs the NVD result*'
        }

        It 'refuses the NVD result of another CVE' {
            { Invoke-Explanation -NvdScore (New-NvdScore -Values @{ Id = 'CVE-2016-2781' }) } |
                Should -Throw -ExpectedMessage '*CVE-2023-4911*CVE-2016-2781*'
        }

        It 'refuses an NVD result with another CVSS score than the finding' {
            $nvdScore = New-NvdScore -Values @{ Cvss = 7.8; CvssVersion = '3.1'; CvssSource = 'Primary' }

            { Invoke-Explanation -NvdScore $nvdScore -FindingField @{ Cvss = 5.5 } } |
                Should -Throw -ExpectedMessage '*CVE-2023-4911*another CVSS score*'
        }
    }

    Context 'parameter validation' {
        It 'refuses a NotAssessed finding, which already has its explanation' {
            { Invoke-Explanation -NotAssessed } |
                Should -Throw -ExpectedMessage '*NotAssessed*no score*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an OnKev of <Label> instead of leaving the sentence out' -ForEach @(
            @{ Label = 'Maybe'; Value = 'Maybe' }
            @{ Label = '$null'; Value = $null }
        ) {
            { Invoke-Explanation -NvdScore (New-NvdScore) -FindingField @{ OnKev = $Value } } |
                Should -Throw -ExpectedMessage '*OnKev and Running must be Yes, No or Unknown*' -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses score <Value>, outside 0 to 100' -ForEach @(
            @{ Value = -0.1 }
            @{ Value = 100.1 }
            @{ Value = [double]::NaN }
        ) {
            { Invoke-Explanation -NvdScore (New-NvdScore) -Score $Value } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartScoreExplanation -Finding ([PSCustomObject]@{ Status = 'Vulnerable' }) -Config (Import-HeadStartConfig) -Score 35
                }
            } | Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses a finding of $null' {
            {
                InModuleScope HeadStart {
                    Get-HeadStartScoreExplanation -Finding $null -Config (Import-HeadStartConfig) -Score 35
                }
            } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
