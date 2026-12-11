# Tests for Get-HeadStartOsvRecordSet: fetches the OSV record of many IDs, each once, one by one
# or in parallel, with a progress bar.
# With MaxParallelRequests 1 the records are fetched in the current runspace, so
# Get-HeadStartOsvRecord is mocked there. In parallel, every record is fetched in its own runspace,
# where Pester mocks do not apply: those tests put the answers in the cache first, so no request
# leaves the computer.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartOsvRecordSet' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartOsvRecordSet inside the module.
        .DESCRIPTION
            Returns the output, and the errors and warnings that left the function, taken from
            the streams with 2>&1 and 3>&1.
        .PARAMETER Id
            The vulnerability IDs.
        .PARAMETER MaxParallelRequests
            Number of records fetched at the same time.
        .PARAMETER CachePath
            The cache folder.
        .EXAMPLE
            Get-RecordSet -Id @('DSA-5514-1')
            Fetches one record with the current mock.
        #>
        function script:Get-RecordSet {
            param(
                [AllowEmptyCollection()][string[]]$Id,
                [int]$MaxParallelRequests = 1,
                [string]$CachePath = 'TestDrive:/cache'
            )

            $arguments = @{ Id = $Id; MaxParallelRequests = $MaxParallelRequests; CachePath = $CachePath }
            InModuleScope HeadStart -Parameters $arguments {
                param($Id, $MaxParallelRequests, $CachePath)
                $settings = @{ ApiUrl = 'https://osv.example.test'; CachePath = $CachePath; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
                $records = @(Get-HeadStartOsvRecordSet -Id $Id -MaxParallelRequests $MaxParallelRequests @settings 2>&1 3>&1)
                @{
                    Output   = @($records | Where-Object { $_ -is [System.Collections.IDictionary] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                }
            }
        }

        $script:earlier = [datetime]::new(2026, 12, 9, 8, 0, 0, [System.DateTimeKind]::Utc)
        $script:now = [datetime]::new(2026, 12, 10, 8, 0, 0, [System.DateTimeKind]::Utc)
    }

    BeforeEach {
        Mock Write-Progress -ModuleName HeadStart { }
    }

    Context 'one record at a time (MaxParallelRequests 1)' {
        BeforeEach {
            # Every ID gets a fresh record of its own, unless a test says otherwise.
            Mock Get-HeadStartOsvRecord -ModuleName HeadStart {
                @{ Id = $Id; Status = 'Fresh'; RetrievedAt = $script:now; Record = @{ id = $Id }; Reason = $null }
            }
        }

        It 'fetches every ID with the address and the request settings' {
            $null = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1')

            Should -Invoke Get-HeadStartOsvRecord -ModuleName HeadStart -Times 2 -Exactly
            Should -Invoke Get-HeadStartOsvRecord -ModuleName HeadStart -Times 2 -Exactly -ParameterFilter {
                $ApiUrl -eq 'https://osv.example.test' -and $CachePath -eq 'TestDrive:/cache' -and $CacheMaxAgeHours -eq 24 -and
                $TimeoutSeconds -eq 30 -and $MaxAttempts -eq 4 -and $RetryDelaySeconds -eq 2 -and $MaxRetryWaitSeconds -eq 120
            }
        }

        It 'returns one dictionary from each ID to its result' {
            $result = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1')

            $result.Output.Count | Should -Be 1
            $result.Output[0].GetType().FullName | Should -BeLike 'System.Collections.Generic.Dictionary*'
            $result.Output[0].Count | Should -Be 2
            $result.Output[0]['DSA-5514-1'].Record['id'] | Should -BeExactly 'DSA-5514-1'
            $result.Output[0]['USN-6663-1'].Status | Should -BeExactly 'Fresh'
        }

        It 'fetches an ID that is given more than once only once' {
            $result = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1', 'DSA-5514-1')

            Should -Invoke Get-HeadStartOsvRecord -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Id -eq 'DSA-5514-1' }
            $result.Output[0].Count | Should -Be 2
        }

        It 'treats IDs that only differ in letter case as different IDs' {
            $result = Get-RecordSet -Id @('DSA-5514-1', 'dsa-5514-1')

            Should -Invoke Get-HeadStartOsvRecord -ModuleName HeadStart -Times 2 -Exactly
            $result.Output[0].Count | Should -Be 2
            $result.Output[0].ContainsKey('dsa-5514-1') | Should -BeTrue
        }

        It 'returns an empty dictionary without a request or progress for no IDs' {
            $result = Get-RecordSet -Id @()

            $result.Output.Count | Should -Be 1
            $result.Output[0].Count | Should -Be 0
            Should -Invoke Get-HeadStartOsvRecord -ModuleName HeadStart -Times 0 -Exactly
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'shows the progress after each record and closes the progress bar' {
            $null = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1', 'DLA-4213-1')

            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '0 of 3 record(s) fetched' -and $PercentComplete -eq 0 }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '1 of 3 record(s) fetched' -and $PercentComplete -eq 33 }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '3 of 3 record(s) fetched' -and $PercentComplete -eq 100 }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Completed }
        }

        It 'writes no warning and no error when every record is fresh' {
            $result = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1')

            $result.Warnings.Count | Should -Be 0
            $result.Errors.Count | Should -Be 0
        }

        It 'does not pass on the warning of each record' {
            Mock Get-HeadStartOsvRecord -ModuleName HeadStart {
                Write-Warning "OSV could not be reached for $Id."
                @{ Id = $Id; Status = 'Fresh'; RetrievedAt = $script:now; Record = @{ id = $Id }; Reason = $null }
            }

            $result = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1')

            $result.Warnings.Count | Should -Be 0
        }

        It 'writes one warning for every failed record, with the number and the first ID and reason' {
            Mock Get-HeadStartOsvRecord -ModuleName HeadStart {
                if ($Id -eq 'USN-6663-1') {
                    return @{ Id = $Id; Status = 'Fresh'; RetrievedAt = $script:now; Record = @{ id = $Id }; Reason = $null }
                }
                @{ Id = $Id; Status = 'Failed'; RetrievedAt = $null; Record = $null; Reason = "OSV could not give the record: timed out for $Id." }
            }

            $result = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1', 'DLA-4213-1')

            $result.Output[0]['DSA-5514-1'].Status | Should -BeExactly 'Failed'
            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -BeExactly 'OSV could not give 2 of 3 record(s), such as DSA-5514-1: OSV could not give the record: timed out for DSA-5514-1.'
        }

        It 'writes one warning for every stale record, with the time of the oldest saved answer' {
            Mock Get-HeadStartOsvRecord -ModuleName HeadStart {
                $time = if ($Id -eq 'DLA-4213-1') { $script:earlier } else { $script:now }
                @{ Id = $Id; Status = 'Stale'; RetrievedAt = $time; Record = @{ id = $Id }; Reason = $null }
            }

            $result = Get-RecordSet -Id @('DSA-5514-1', 'DLA-4213-1')

            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -BeExactly 'OSV could not be reached for 2 of 2 record(s): HeadStart uses saved answers instead, the oldest from 2026-12-09 08:00:00Z.'
        }

        It 'passes on the first error of each kind, and counts the others in a warning' {
            Mock Get-HeadStartOsvRecord -ModuleName HeadStart {
                if ($Id -eq 'USN-6663-1') {
                    Write-Error -Message 'The cache folder is full.' -ErrorId 'HeadStartTestOther'
                } else {
                    Write-Error -Message "The cache file of $Id could not be written." -ErrorId 'HeadStartCacheWriteFailed'
                }
                @{ Id = $Id; Status = 'Fresh'; RetrievedAt = $script:now; Record = @{ id = $Id }; Reason = $null }
            }

            $result = Get-RecordSet -Id @('DSA-5514-1', 'USN-6663-1', 'DLA-4213-1', 'DSA-5600-1')

            $result.Errors.Count | Should -Be 2
            $result.Errors[0].Exception.Message | Should -BeExactly 'The cache file of DSA-5514-1 could not be written.'
            $result.Errors[1].Exception.Message | Should -BeExactly 'The cache folder is full.'
            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -BeExactly '2 more error(s) like the ones above were not shown.'
            $result.Output[0].Count | Should -Be 4
        }

        It 'lets an exception stop the call' {
            Mock Get-HeadStartOsvRecord -ModuleName HeadStart { throw 'a bug in the request layer' }

            { Get-RecordSet -Id @('DSA-5514-1') } | Should -Throw '*a bug in the request layer*'
        }
    }

    Context 'several records at the same time (MaxParallelRequests 4)' {
        BeforeEach {
            # Answers saved in the cache a moment ago, so every runspace reads its record from the
            # cache and no request leaves the computer. DLA-4213-1 holds the record of another ID.
            $script:cachePath = Join-Path -Path $TestDrive -ChildPath 'parallel-cache'
            $script:parallelIds = @('DSA-5514-1', 'USN-6663-1', 'DLA-4213-1', 'DSA-5600-1', 'USN-8625-1', 'DEBIAN-CVE-2010-4756')
            InModuleScope HeadStart -Parameters @{ CachePath = $script:cachePath; Ids = $script:parallelIds } {
                param($CachePath, $Ids)
                foreach ($id in $Ids) {
                    $content = if ($id -eq 'DLA-4213-1') { '{"id":"DSA-1-1"}' } else { '{"id":"' + $id + '"}' }
                    $file = Get-HeadStartCacheFile -CachePath $CachePath -Source 'OSV' -Method 'Get' -Uri "https://osv.example.test/v1/vulns/$id"
                    Save-HeadStartCacheEntry -Path $file -Content $content -RetrievedAt (Get-Date -AsUTC)
                }
            }
        }

        It 'returns the result of every ID, each from its own runspace' {
            $result = Get-RecordSet -Id $script:parallelIds -MaxParallelRequests 4 -CachePath $script:cachePath

            $records = $result.Output[0]
            $records.Count | Should -Be 6
            foreach ($id in $script:parallelIds | Where-Object { $_ -ne 'DLA-4213-1' }) {
                $records[$id].Status | Should -BeExactly 'Fresh'
                $records[$id].Record['id'] | Should -BeExactly $id
            }
            $records['DLA-4213-1'].Status | Should -BeExactly 'Failed'
            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -BeLike 'OSV could not give 1 of 6 record(s), such as DLA-4213-1:*'
        }

        It 'fetches every ID once when there are fewer IDs than workers and an ID is given twice' {
            $ids = @('DSA-5514-1', 'USN-6663-1', 'DSA-5514-1')

            $result = Get-RecordSet -Id $ids -MaxParallelRequests 4 -CachePath $script:cachePath

            $result.Output[0].Count | Should -Be 2
            $result.Output[0]['DSA-5514-1'].Status | Should -BeExactly 'Fresh'
            $result.Output[0]['USN-6663-1'].Status | Should -BeExactly 'Fresh'
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '2 of 2 record(s) fetched' }
        }

        It 'shows the progress in the current runspace' {
            $null = Get-RecordSet -Id $script:parallelIds -MaxParallelRequests 4 -CachePath $script:cachePath

            Should -Invoke Write-Progress -ModuleName HeadStart -Times 7 -Exactly -ParameterFilter { -not $Completed }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Status -eq '6 of 6 record(s) fetched' }
            Should -Invoke Write-Progress -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Completed }
        }
    }

    Context 'invalid parameters' {
        It 'refuses the ID <Id>' -ForEach @(
            @{ Id = '../admin' }
            @{ Id = 'DSA 5514' }
            @{ Id = '' }
        ) {
            { Get-RecordSet -Id @('DSA-5514-1', $Id) } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses MaxParallelRequests <Value>, outside 1 to 32' -ForEach @(
            @{ Value = 0 }
            @{ Value = 33 }
        ) {
            { Get-RecordSet -Id @('DSA-5514-1') -MaxParallelRequests $Value } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
