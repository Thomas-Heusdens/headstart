# Tests for Get-HeadStartOsvRecord: fetches the full OSV record of one vulnerability ID.
# Invoke-HeadStartApiRequest is mocked, so no network is used; the record is a real OSV answer
# saved in tests/Fixtures/osv/.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $fixtureDirectory = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/osv'
    $script:recordAnswer = Get-Content -LiteralPath (Join-Path $fixtureDirectory 'vuln-DEBIAN-CVE-2010-4756.json') -Raw
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartOsvRecord' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartOsvRecord inside the module.
        .DESCRIPTION
            Returns the result, and the errors and warnings that left the function, taken from
            the streams with 2>&1 and 3>&1.
        .PARAMETER Id
            The vulnerability ID.
        .PARAMETER ApiUrl
            The OSV API address.
        .EXAMPLE
            Get-Record -Id 'DEBIAN-CVE-2010-4756'
            Fetches one record with the current mock.
        #>
        function script:Get-Record {
            param(
                [string]$Id = 'DEBIAN-CVE-2010-4756',
                [string]$ApiUrl = 'https://osv.example.test'
            )

            $arguments = @{ Id = $Id; ApiUrl = $ApiUrl }
            InModuleScope HeadStart -Parameters $arguments {
                param($Id, $ApiUrl)
                $settings = @{ CachePath = 'TestDrive:/cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
                $records = @(Get-HeadStartOsvRecord -Id $Id -ApiUrl $ApiUrl @settings 2>&1 3>&1)
                @{
                    Output   = @($records | Where-Object { $_ -is [hashtable] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                }
            }
        }

        $script:earlier = [datetime]::new(2026, 12, 9, 8, 0, 0, [System.DateTimeKind]::Utc)
        $script:now = [datetime]::new(2026, 12, 10, 8, 0, 0, [System.DateTimeKind]::Utc)
    }

    BeforeEach {
        # Every request gets the real record, unless a test says otherwise.
        Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
            @{ Content = $script:recordAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
        }
    }

    Context 'the request' {
        It 'sends one GET to the vulns address of the ID, with no gap and the request settings' {
            $null = Get-Record

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Source -eq 'OSV' -and $Method -eq 'Get' -and $Uri -eq 'https://osv.example.test/v1/vulns/DEBIAN-CVE-2010-4756' -and
                -not $PesterBoundParameters.ContainsKey('Body') -and $MinimumIntervalMilliseconds -eq 0 -and $CachePath -eq 'TestDrive:/cache' -and
                $CacheMaxAgeHours -eq 24 -and $TimeoutSeconds -eq 30 -and $MaxAttempts -eq 4 -and
                $RetryDelaySeconds -eq 2 -and $MaxRetryWaitSeconds -eq 120
            }
        }

        It 'adds the vulns path to an address with a path of its own' {
            $null = Get-Record -ApiUrl 'https://osv.example.test/mirror/'

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://osv.example.test/mirror/v1/vulns/DEBIAN-CVE-2010-4756'
            }
        }
    }

    Context 'a real record' {
        It 'returns the record as a hashtable, with the ID, Fresh and the time it arrived' {
            $result = Get-Record

            $result.Output.Count | Should -Be 1
            $result.Output[0].Id | Should -BeExactly 'DEBIAN-CVE-2010-4756'
            $result.Output[0].Status | Should -BeExactly 'Fresh'
            $result.Output[0].RetrievedAt | Should -Be $script:now
            $result.Output[0].Reason | Should -BeNullOrEmpty
            $result.Output[0].Record | Should -BeOfType ([System.Collections.IDictionary])
            $result.Output[0].Record['id'] | Should -BeExactly 'DEBIAN-CVE-2010-4756'
            $result.Output[0].Record['upstream'] | Should -Be @('CVE-2010-4756')
            $result.Output[0].Record['affected'].Count | Should -Be 3
        }

        It 'returns Stale and the time of a saved answer that was used instead' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:recordAnswer; Status = 'Stale'; RetrievedAt = $script:earlier; FromCache = $true }
            }

            $result = Get-Record

            $result.Output[0].Status | Should -BeExactly 'Stale'
            $result.Output[0].RetrievedAt | Should -Be $script:earlier
            $result.Output[0].Record['id'] | Should -BeExactly 'DEBIAN-CVE-2010-4756'
        }

        It 'writes no error and no warning' {
            $result = Get-Record

            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 0
        }
    }

    Context 'a request that fails' {
        It 'returns Failed with the reason, and no record, error or warning' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'OSV refused the request to https://osv.example.test/v1/vulns/DEBIAN-CVE-2010-4756 with status 404 (Not Found).' -ErrorId 'HeadStartHttpRefused'
            }

            $result = Get-Record

            $result.Output.Count | Should -Be 1
            $result.Output[0].Id | Should -BeExactly 'DEBIAN-CVE-2010-4756'
            $result.Output[0].Status | Should -BeExactly 'Failed'
            $result.Output[0].Reason | Should -BeLike 'OSV could not give the record:*status 404*'
            $result.Output[0].Record | Should -BeNullOrEmpty
            $result.Output[0].RetrievedAt | Should -BeNullOrEmpty
            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 0
        }

        It 'returns Failed with a reason when the request layer returns nothing and writes no error' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart { }

            $result = Get-Record

            $result.Output[0].Status | Should -BeExactly 'Failed'
            $result.Output[0].Reason | Should -BeLike 'OSV could not give the record:*no answer*'
        }
    }

    Context 'an answer that cannot be used' {
        It 'returns Failed when the answer is <Case>' -ForEach @(
            @{ Case = 'not JSON'; Content = '<html>maintenance</html>' }
            @{ Case = 'a JSON list'; Content = '[{"id":"DEBIAN-CVE-2010-4756"}]' }
            @{ Case = 'a record without id'; Content = '{"details":"no id"}' }
            @{ Case = 'a record with an id that is not text'; Content = '{"id":42}' }
            @{ Case = 'the record of another ID'; Content = '{"id":"DSA-5514-1"}' }
            @{ Case = 'the record of the ID in other letter case'; Content = '{"id":"debian-cve-2010-4756"}' }
        ) {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $Content; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Get-Record

            $result.Output[0].Status | Should -BeExactly 'Failed'
            $result.Output[0].Reason | Should -BeExactly 'The answer of OSV could not be read: it is not the record of this ID in the form the OSV API documents.'
            $result.Output[0].Record | Should -BeNullOrEmpty
            $result.Output[0].RetrievedAt | Should -Be $script:now
            $result.Warnings.Count | Should -Be 0
        }

        It 'never repeats a value from the answer in the reason' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = '{"id":"<script>alert(1)</script>"}'; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Get-Record

            $result.Output[0].Reason | Should -Not -BeLike '*script*'
        }
    }

    Context 'errors that are passed on' {
        It 'uses the answer and passes on a cache error written with it' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The cache file could not be written.' -ErrorId 'HeadStartCacheWriteFailed'
                @{ Content = $script:recordAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Get-Record

            $result.Output[0].Status | Should -BeExactly 'Fresh'
            $result.Output[0].Record['id'] | Should -BeExactly 'DEBIAN-CVE-2010-4756'
            $result.Errors.Count | Should -Be 1
            $result.Errors[0].Exception.Message | Should -BeLike '*cache file could not be written*'
        }

        It 'lets an exception that is not an HTTP failure stop the call' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart { throw 'a bug in the request layer' }

            { Get-Record } | Should -Throw '*a bug in the request layer*'
        }
    }

    Context 'the result' {
        It 'returns one hashtable with exactly Id, Status, RetrievedAt, Record and Reason' {
            $result = Get-Record

            $result.Output.Count | Should -Be 1
            $result.Output[0].Keys | Sort-Object | Should -Be @('Id', 'Reason', 'Record', 'RetrievedAt', 'Status')
        }
    }

    Context 'invalid parameters' {
        It 'refuses the ID <Id>' -ForEach @(
            @{ Id = '' }
            @{ Id = '../admin' }
            @{ Id = 'DSA-5514-1?x=1' }
            @{ Id = 'DSA 5514' }
            @{ Id = 'DSA%2F5514' }
            @{ Id = '-DSA-5514-1' }
        ) {
            { Get-Record -Id $Id } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'refuses an address that is not https' {
            { Get-Record -ApiUrl 'http://osv.example.test' } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
