# Tests for ConvertTo-HeadStartFindingRow: one finding as one row of text fields.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'ConvertTo-HeadStartFindingRow' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: builds one finding in libssl3, from source package openssl, on host01.
        .DESCRIPTION
            Without parameters: a scored finding with every field filled in.
        .PARAMETER Finding
            Values for New-HeadStartFinding that differ. A value of $null leaves that field out.
        .PARAMETER NotAssessed
            Builds a NotAssessed finding with this explanation instead.
        .EXAMPLE
            Get-TestFinding -Finding @{ Cvss = $null; CvssVersion = $null }
            Returns a finding without a CVSS score.
        #>
        function script:Get-TestFinding {
            param(
                [hashtable]$Finding = @{},
                [string]$NotAssessed
            )

            InModuleScope HeadStart -Parameters @{ Changes = $Finding; NotAssessed = $NotAssessed } {
                param($Changes, $NotAssessed)

                $hostObject = New-HeadStartHost -Address 'host01.example.test' -Port 2222 -User 'scanuser' -Status 'Ready' -Ecosystem 'Debian:12'
                $package = New-HeadStartPackage -TargetHost $hostObject -Name 'libssl3' -Version '3.0.9-1+b1' `
                    -SourceName 'openssl' -SourceVersion '3.0.9-1' -Running 'No'
                if ($NotAssessed) {
                    return New-HeadStartFinding -Package $package -Status 'NotAssessed' -Explanation $NotAssessed
                }

                $values = @{
                    Cve          = 'CVE-2023-5363'
                    OsvIds       = @('DEBIAN-CVE-2023-5363', 'DSA-5532-1')
                    FixedVersion = '3.0.11-1~deb12u2'
                    Cvss         = 7.5
                    CvssVersion  = '3.1'
                    OnKev        = 'No'
                    Score        = 37.5
                    Explanation  = 'Score 37.5. CVSS 7.5 (v3.1).'
                }
                foreach ($key in $Changes.Keys) {
                    $values[$key] = $Changes[$key]
                }
                $parameters = @{}
                foreach ($key in $values.Keys) {
                    if ($null -ne $values[$key]) {
                        $parameters[$key] = $values[$key]
                    }
                }
                New-HeadStartFinding -Package $package -Status 'Vulnerable' @parameters
            }
        }

        <#
        .SYNOPSIS
            Test helper: runs ConvertTo-HeadStartFindingRow inside the module.
        .PARAMETER Finding
            The findings to turn into rows, sent through the pipeline.
        .EXAMPLE
            Get-Row -Finding (Get-TestFinding)
            Returns one row.
        #>
        function script:Get-Row {
            param([object[]]$Finding)

            InModuleScope HeadStart -Parameters @{ Finding = $Finding } {
                param($Finding)
                $Finding | ConvertTo-HeadStartFindingRow
            }
        }
    }

    Context 'the fields' {
        It 'has the same fields in the same order for every finding (<Kind>)' -ForEach @(
            @{ Kind = 'Vulnerable' }
            @{ Kind = 'NotAssessed' }
        ) {
            $finding = if ($Kind -eq 'Vulnerable') { Get-TestFinding } else { Get-TestFinding -NotAssessed 'Package unknown to OSV.' }

            (Get-Row -Finding $finding).PSObject.Properties.Name -join ',' | Should -Be (@(
                    'Score', 'Status', 'Host', 'Port', 'Ecosystem', 'Package', 'Version', 'SourcePackage', 'SourceVersion'
                    'Cve', 'OsvIds', 'FixedVersion', 'Cvss', 'CvssVersion', 'OnKev', 'Running', 'Explanation'
                ) -join ',')
        }

        It 'takes every value from the finding, its package and its host' {
            $row = Get-Row -Finding (Get-TestFinding)

            $row.Score | Should -BeExactly '37.5'
            $row.Status | Should -BeExactly 'Vulnerable'
            $row.Host | Should -BeExactly 'host01.example.test'
            $row.Port | Should -BeExactly '2222'
            $row.Ecosystem | Should -BeExactly 'Debian:12'
            $row.Package | Should -BeExactly 'libssl3'
            $row.Version | Should -BeExactly '3.0.9-1+b1'
            $row.SourcePackage | Should -BeExactly 'openssl'
            $row.SourceVersion | Should -BeExactly '3.0.9-1'
            $row.Cve | Should -BeExactly 'CVE-2023-5363'
            $row.OsvIds | Should -BeExactly 'DEBIAN-CVE-2023-5363 DSA-5532-1'
            $row.FixedVersion | Should -BeExactly '3.0.11-1~deb12u2'
            $row.Cvss | Should -BeExactly '7.5'
            $row.CvssVersion | Should -BeExactly '3.1'
            $row.OnKev | Should -BeExactly 'No'
            $row.Running | Should -BeExactly 'No'
            $row.Explanation | Should -BeExactly 'Score 37.5. CVSS 7.5 (v3.1).'
        }

        It 'holds only text, so every exporter writes the same value' {
            $row = Get-Row -Finding (Get-TestFinding -Finding @{ Cvss = $null; CvssVersion = $null })

            foreach ($property in $row.PSObject.Properties) {
                $property.Value | Should -BeOfType [string] -Because $property.Name
            }
        }

        It 'does not hold the user name of the SSH login' {
            $row = Get-Row -Finding (Get-TestFinding)

            $row.PSObject.Properties.Value | Should -Not -Contain 'scanuser'
        }
    }

    Context 'missing data' {
        It 'leaves the CVSS fields empty without a score, never 0' {
            $row = Get-Row -Finding (Get-TestFinding -Finding @{ Cvss = $null; CvssVersion = $null })

            $row.Cvss | Should -BeExactly ''
            $row.CvssVersion | Should -BeExactly ''
        }

        It 'keeps a real CVSS score and a real score of 0 as 0.0' {
            $row = Get-Row -Finding (Get-TestFinding -Finding @{ Cvss = 0.0; Score = 0.0 })

            $row.Cvss | Should -BeExactly '0.0'
            $row.Score | Should -BeExactly '0.0'
        }

        It 'leaves Cve and FixedVersion empty when they are not known' {
            $row = Get-Row -Finding (Get-TestFinding -Finding @{ Cve = $null; FixedVersion = $null; OnKev = 'Unknown'; OsvIds = @('DLA-4213-1') })

            $row.Cve | Should -BeExactly ''
            $row.FixedVersion | Should -BeExactly ''
            $row.OsvIds | Should -BeExactly 'DLA-4213-1'
            $row.OnKev | Should -BeExactly 'Unknown'
        }

        It 'shows a NotAssessed finding with its reason, and nothing that looks like a result' {
            $row = Get-Row -Finding (Get-TestFinding -NotAssessed 'Package unknown to OSV.')

            $row.Status | Should -BeExactly 'NotAssessed'
            $row.Package | Should -BeExactly 'libssl3'
            $row.Explanation | Should -BeExactly 'Package unknown to OSV.'
            foreach ($name in 'Score', 'Cve', 'OsvIds', 'FixedVersion', 'Cvss', 'CvssVersion', 'OnKev') {
                $row.$name | Should -BeExactly '' -Because $name
            }
        }
    }

    Context 'the text' {
        It 'writes numbers with a point on a computer that uses a comma' {
            $finding = Get-TestFinding
            $before = [cultureinfo]::CurrentCulture
            try {
                [cultureinfo]::CurrentCulture = 'nl-BE'
                $row = Get-Row -Finding $finding
            } finally {
                [cultureinfo]::CurrentCulture = $before
            }

            $row.Score | Should -BeExactly '37.5'
            $row.Cvss | Should -BeExactly '7.5'
        }

        It 'writes a whole score with one decimal, like the explanation does' {
            (Get-Row -Finding (Get-TestFinding -Finding @{ Score = 79 })).Score | Should -BeExactly '79.0'
        }

        It 'puts an explanation with line breaks on one line' {
            $row = Get-Row -Finding (Get-TestFinding -NotAssessed "OSV could not be asked:`r`n  time-out.`nTry again.")

            $row.Explanation | Should -BeExactly 'OSV could not be asked: time-out. Try again.'
        }

        It 'does not escape anything: each exporter does that for its own format' {
            $row = Get-Row -Finding (Get-TestFinding -NotAssessed 'a <b> & "c"')

            $row.Explanation | Should -BeExactly 'a <b> & "c"'
        }
    }

    Context 'the input' {
        It 'gives one row per finding, in the order they were given' {
            $findings = @(
                Get-TestFinding -Finding @{ Cve = 'CVE-2024-0002' }
                Get-TestFinding -NotAssessed 'Package unknown to OSV.'
                Get-TestFinding -Finding @{ Cve = 'CVE-2024-0001' }
            )

            (Get-Row -Finding $findings).Cve | Should -Be @('CVE-2024-0002', '', 'CVE-2024-0001')
        }

        It 'refuses an object that is not a HeadStart.Finding' {
            { InModuleScope HeadStart { ConvertTo-HeadStartFindingRow -Finding ([PSCustomObject]@{ Cve = 'CVE-2023-5363' }) } } |
                Should -Throw -ExpectedMessage '*HeadStart.Finding*'
        }

        It 'refuses a finding of $null' {
            { InModuleScope HeadStart { ConvertTo-HeadStartFindingRow -Finding $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
