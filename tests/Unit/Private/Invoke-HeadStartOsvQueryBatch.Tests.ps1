# Tests for Invoke-HeadStartOsvQueryBatch: asks OSV which vulnerabilities affect each lookup key,
# in batches, and follows next_page_token. Invoke-HeadStartApiRequest is mocked, so no network
# is used; the answers are real OSV answers saved in tests/Fixtures/osv/.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop

    $fixtureDirectory = Join-Path -Path $PSScriptRoot -ChildPath '../../Fixtures/osv'
    $script:batchAnswer = Get-Content -LiteralPath (Join-Path $fixtureDirectory 'querybatch.json') -Raw
    $script:firstPage = Get-Content -LiteralPath (Join-Path $fixtureDirectory 'querybatch-page-1.json') -Raw
    $script:lastPage = Get-Content -LiteralPath (Join-Path $fixtureDirectory 'querybatch-page-last.json') -Raw
    $script:firstPageToken = ($script:firstPage | ConvertFrom-Json).results[0].next_page_token
    $script:withoutVersionAnswer = Get-Content -LiteralPath (Join-Path $fixtureDirectory 'querybatch-without-version.json') -Raw
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartOsvQueryBatch' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: a lookup key as Group-HeadStartPackageVersion returns it.
        .DESCRIPTION
            Packages is left empty: the function under test does not use it.
        .PARAMETER Name
            Source package name.
        .PARAMETER Version
            Source package version.
        .PARAMETER Ecosystem
            OSV ecosystem.
        .EXAMPLE
            New-Key -Name 'glibc' -Version '2.36-9'
            Returns the key Debian:12 glibc 2.36-9.
        #>
        function script:New-Key {
            param([string]$Name, [string]$Version, [string]$Ecosystem = 'Debian:12')

            @{ Ecosystem = $Ecosystem; Name = $Name; Version = $Version; Packages = [System.Collections.Generic.List[psobject]]::new() }
        }

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartOsvQueryBatch inside the module.
        .DESCRIPTION
            Returns the result list, and the errors and warnings that left the function, taken
            from the streams with 2>&1 and 3>&1.
        .PARAMETER LookupKey
            The lookup keys.
        .PARAMETER BatchSize
            Maximum number of queries per request.
        .PARAMETER ApiUrl
            The OSV API address.
        .PARAMETER WithoutVersion
            Asks without the version.
        .EXAMPLE
            Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9')
            Asks OSV about one key with the current mock.
        #>
        function script:Invoke-QueryBatch {
            param(
                [AllowEmptyCollection()][object[]]$LookupKey,
                [int]$BatchSize = 1000,
                [string]$ApiUrl = 'https://osv.example.test',
                [switch]$WithoutVersion
            )

            $arguments = @{ LookupKey = $LookupKey; BatchSize = $BatchSize; ApiUrl = $ApiUrl; WithoutVersion = [bool]$WithoutVersion }
            InModuleScope HeadStart -Parameters $arguments {
                param($LookupKey, $BatchSize, $ApiUrl, $WithoutVersion)
                $settings = @{ CachePath = 'TestDrive:/cache'; CacheMaxAgeHours = 24; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
                $records = @(Invoke-HeadStartOsvQueryBatch -LookupKey $LookupKey -ApiUrl $ApiUrl -BatchSize $BatchSize -WithoutVersion:$WithoutVersion @settings 2>&1 3>&1)
                @{
                    Output   = @($records | Where-Object { $_ -is [System.Collections.Generic.List[hashtable]] })
                    Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                    Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                }
            }
        }

        $script:earlier = [datetime]::new(2026, 12, 9, 8, 0, 0, [System.DateTimeKind]::Utc)
        $script:now = [datetime]::new(2026, 12, 10, 8, 0, 0, [System.DateTimeKind]::Utc)
    }

    BeforeEach {
        # Every request gets a fresh answer with an empty result per query, unless a test says otherwise.
        $script:sentBodies = [System.Collections.Generic.List[string]]::new()
        Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
            $script:sentBodies.Add($Body)
            $count = @(($Body | ConvertFrom-Json).queries).Count
            $results = @(1..$count | ForEach-Object { '{}' }) -join ','
            @{ Content = "{""results"":[$results]}"; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
        }
    }

    Context 'the request' {
        It 'sends one POST to the querybatch address of OSV, with no gap and the request settings' {
            $null = Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9')

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Source -eq 'OSV' -and $Method -eq 'Post' -and $Uri -eq 'https://osv.example.test/v1/querybatch' -and
                $MinimumIntervalMilliseconds -eq 0 -and $CachePath -eq 'TestDrive:/cache' -and $CacheMaxAgeHours -eq 24 -and
                $TimeoutSeconds -eq 30 -and $MaxAttempts -eq 4 -and $RetryDelaySeconds -eq 2 -and $MaxRetryWaitSeconds -eq 120
            }
        }

        It 'sends every key as a query with ecosystem, name and version, in input order, as fixed JSON' {
            $keys = @(
                New-Key -Name 'glibc' -Version '2.36-9'
                New-Key -Name 'xz-utils' -Version '5.6.1+really5.4.5-1ubuntu0.4' -Ecosystem 'Ubuntu:24.04:LTS'
            )

            $null = Invoke-QueryBatch -LookupKey $keys

            $script:sentBodies.Count | Should -Be 1
            $script:sentBodies[0] | Should -BeExactly '{"queries":[{"package":{"ecosystem":"Debian:12","name":"glibc"},"version":"2.36-9"},{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"xz-utils"},"version":"5.6.1+really5.4.5-1ubuntu0.4"}]}'
        }

        It 'adds the querybatch path to an address with a path of its own' {
            $null = Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9') -ApiUrl 'https://osv.example.test/mirror/'

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://osv.example.test/mirror/v1/querybatch'
            }
        }

        It 'splits the keys into requests of at most BatchSize queries' {
            $keys = foreach ($number in 1..5) {
                New-Key -Name "package$number" -Version '1.0-1'
            }

            $result = Invoke-QueryBatch -LookupKey $keys -BatchSize 2

            @($script:sentBodies | ForEach-Object { @(($_ | ConvertFrom-Json).queries).Count }) | Should -Be @(2, 2, 1)
            $result.Output[0].Count | Should -Be 5
        }

        It 'sends no request and returns an empty List for no keys' {
            $result = Invoke-QueryBatch -LookupKey @()

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 0 -Exactly
            , $result.Output[0] | Should -BeOfType ([System.Collections.Generic.List[hashtable]])
            $result.Output[0].Count | Should -Be 0
        }
    }

    Context 'a real answer' {
        BeforeEach {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:batchAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }
            $script:keys = @(
                New-Key -Name 'glibc' -Version '2.36-9'
                New-Key -Name 'base-files' -Version '12.4+deb12u15'
                New-Key -Name 'xz-utils' -Version '5.6.1+really5.4.5-1ubuntu0.4' -Ecosystem 'Ubuntu:24.04:LTS'
            )
        }

        It 'returns one result per key, in input order, with the key itself' {
            $result = Invoke-QueryBatch -LookupKey $script:keys

            $result.Output[0].Count | Should -Be 3
            foreach ($index in 0..2) {
                [object]::ReferenceEquals($result.Output[0][$index].Key, $script:keys[$index]) | Should -BeTrue
            }
        }

        It 'returns the vulnerability IDs of a key with matches' {
            $result = Invoke-QueryBatch -LookupKey $script:keys

            $glibc = $result.Output[0][0]
            $glibc.Status | Should -BeExactly 'Fresh'
            $glibc.VulnIds.Count | Should -Be 59
            $glibc.VulnIds[0] | Should -BeExactly 'DEBIAN-CVE-2010-4756'
            $glibc.RetrievedAt | Should -Be $script:now
            $glibc.Reason | Should -BeNullOrEmpty
        }

        It 'returns an empty ID list, not a failure, for a key OSV answered without matches' {
            $result = Invoke-QueryBatch -LookupKey $script:keys

            foreach ($index in 1, 2) {
                $result.Output[0][$index].Status | Should -BeExactly 'Fresh'
                $result.Output[0][$index].VulnIds.Count | Should -Be 0
            }
        }

        It 'marks the results Stale and keeps the time of a saved answer that was used instead' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:batchAnswer; Status = 'Stale'; RetrievedAt = $script:earlier; FromCache = $true }
            }

            $result = Invoke-QueryBatch -LookupKey $script:keys

            $result.Output[0][0].Status | Should -BeExactly 'Stale'
            $result.Output[0][0].RetrievedAt | Should -Be $script:earlier
        }

        It 'writes no error and no warning' {
            $result = Invoke-QueryBatch -LookupKey $script:keys

            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 0
        }
    }

    Context 'pagination' {
        BeforeEach {
            # The first request answers the kernel with its first page (with a token) and zlib
            # without matches; the follow-up answers the kernel with its last page (no token).
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $script:sentBodies.Add($Body)
                if ($Body -match 'page_token') {
                    @{ Content = $script:lastPage; Status = 'Stale'; RetrievedAt = $script:earlier; FromCache = $true }
                } else {
                    $first = ($script:firstPage | ConvertFrom-Json).results[0] | ConvertTo-Json -Depth 5 -Compress
                    @{ Content = "{""results"":[$first,{}]}"; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
                }
            }
            $script:keys = @(
                New-Key -Name 'linux' -Version '6.1.27-1'
                New-Key -Name 'zlib' -Version '1:1.2.13.dfsg-1'
            )
        }

        It 'asks again only for the key with a next_page_token, with that token' {
            $null = Invoke-QueryBatch -LookupKey $script:keys

            $script:sentBodies.Count | Should -Be 2
            $followUp = ($script:sentBodies[1] | ConvertFrom-Json).queries
            @($followUp).Count | Should -Be 1
            $followUp[0].package.name | Should -BeExactly 'linux'
            $followUp[0].version | Should -BeExactly '6.1.27-1'
            $followUp[0].page_token | Should -BeExactly $script:firstPageToken
        }

        It 'returns the IDs of every page together, each once' {
            $result = Invoke-QueryBatch -LookupKey $script:keys

            $linux = $result.Output[0][0]
            $linux.VulnIds.Count | Should -Be 1620
            @($linux.VulnIds | Sort-Object -Unique).Count | Should -Be 1620
            $result.Output[0][1].VulnIds.Count | Should -Be 0
        }

        It 'keeps the oldest time and Stale when one page came from an older saved answer' {
            $result = Invoke-QueryBatch -LookupKey $script:keys

            $result.Output[0][0].Status | Should -BeExactly 'Stale'
            $result.Output[0][0].RetrievedAt | Should -Be $script:earlier
            $result.Output[0][1].Status | Should -BeExactly 'Fresh'
            $result.Output[0][1].RetrievedAt | Should -Be $script:now
        }

        It 'stops with a failure when OSV returns the same token again, and keeps the IDs found' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $first = ($script:firstPage | ConvertFrom-Json).results[0] | ConvertTo-Json -Depth 5 -Compress
                @{ Content = "{""results"":[$first]}"; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @($script:keys[0])

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 2 -Exactly
            $result.Output[0][0].Status | Should -BeExactly 'Failed'
            $result.Output[0][0].Reason | Should -BeLike '*same page*'
            $result.Output[0][0].VulnIds.Count | Should -Be 1000
            $result.Warnings.Count | Should -Be 1
        }
    }

    Context 'without the version' {
        It 'sends every key without its version, as fixed JSON' {
            $keys = @(
                New-Key -Name 'bash' -Version '5.2.15-2'
                New-Key -Name 'base-files' -Version '12.4+deb12u15'
            )

            $null = Invoke-QueryBatch -LookupKey $keys -WithoutVersion

            $script:sentBodies[0] | Should -BeExactly '{"queries":[{"package":{"ecosystem":"Debian:12","name":"bash"}},{"package":{"ecosystem":"Debian:12","name":"base-files"}}]}'
        }

        It 'returns the record IDs for a known package and none for a package without records (real answer)' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:withoutVersionAnswer; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }
            $keys = @(
                New-Key -Name 'bash' -Version '5.2.15-2'
                New-Key -Name 'base-files' -Version '12.4+deb12u15'
                New-Key -Name 'headstart-no-such-package' -Version '1.0-1'
            )

            $result = Invoke-QueryBatch -LookupKey $keys -WithoutVersion

            $result.Output[0][0].VulnIds.Count | Should -Be 16
            $result.Output[0][1].VulnIds.Count | Should -Be 0
            $result.Output[0][2].VulnIds.Count | Should -Be 0
            @($result.Output[0] | ForEach-Object { $_.Status }) | Should -Be @('Fresh', 'Fresh', 'Fresh')
        }

        It 'does not ask for the next page of a key that already has an ID' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $first = ($script:firstPage | ConvertFrom-Json).results[0] | ConvertTo-Json -Depth 5 -Compress
                @{ Content = "{""results"":[$first]}"; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @(New-Key -Name 'linux' -Version '6.1.27-1') -WithoutVersion

            Should -Invoke Invoke-HeadStartApiRequest -ModuleName HeadStart -Times 1 -Exactly
            $result.Output[0][0].VulnIds.Count | Should -Be 1000
            $result.Output[0][0].Status | Should -BeExactly 'Fresh'
        }

        It 'asks for the next page, without the version, of a key whose page had no ID but a token' {
            # When a request passes 3,000 vulnerabilities in total, OSV can return a query's
            # first page empty with a token; that is not "no record".
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $script:sentBodies.Add($Body)
                if ($Body -match 'page_token') {
                    @{ Content = '{"results":[{"vulns":[{"id":"DEBIAN-CVE-2022-3715"}],"next_page_token":"next-2"}]}'; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
                } else {
                    @{ Content = '{"results":[{"next_page_token":"next-1"},{}]}'; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
                }
            }

            $result = Invoke-QueryBatch -LookupKey @((New-Key -Name 'bash' -Version '5.2.15-2'), (New-Key -Name 'base-files' -Version '12.4+deb12u15')) -WithoutVersion

            $script:sentBodies.Count | Should -Be 2
            $script:sentBodies[1] | Should -BeExactly '{"queries":[{"package":{"ecosystem":"Debian:12","name":"bash"},"page_token":"next-1"}]}'
            $result.Output[0][0].VulnIds | Should -Be @('DEBIAN-CVE-2022-3715')
            $result.Output[0][1].VulnIds.Count | Should -Be 0
        }
    }

    Context 'a request that fails' {
        BeforeEach {
            # The second of three batches fails with an HTTP error.
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                $script:sentBodies.Add($Body)
                if ($script:sentBodies.Count -eq 2) {
                    Write-Error -Message 'The request to https://osv.example.test/v1/querybatch timed out after 4 attempt(s).' -ErrorId 'HeadStartHttpTimedOut'
                    return
                }
                $count = @(($Body | ConvertFrom-Json).queries).Count
                $results = @(1..$count | ForEach-Object { '{}' }) -join ','
                @{ Content = "{""results"":[$results]}"; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }
            $script:keys = foreach ($number in 1..5) {
                New-Key -Name "package$number" -Version '1.0-1'
            }
        }

        It 'marks only the keys of the failed batch Failed, with the reason, and answers the others' {
            $result = Invoke-QueryBatch -LookupKey $script:keys -BatchSize 2

            @($result.Output[0] | ForEach-Object { $_.Status }) | Should -Be @('Fresh', 'Fresh', 'Failed', 'Failed', 'Fresh')
            $result.Output[0][2].Reason | Should -BeLike '*timed out after 4 attempt(s)*'
            $result.Output[0][2].VulnIds.Count | Should -Be 0
            $result.Output[0][2].RetrievedAt | Should -BeNullOrEmpty
        }

        It 'writes one warning that names the number of keys, and no error' {
            $result = Invoke-QueryBatch -LookupKey $script:keys -BatchSize 2

            $result.Errors.Count | Should -Be 0
            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -BeLike '*2 package version(s)*timed out after 4 attempt(s)*not assessed*'
        }
    }

    Context 'an answer that cannot be used' {
        It 'marks every key of the batch Failed when the answer is not JSON' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = '<html>maintenance</html>'; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @((New-Key -Name 'glibc' -Version '2.36-9'), (New-Key -Name 'zlib' -Version '1:1.2.13.dfsg-1'))

            @($result.Output[0] | ForEach-Object { $_.Status }) | Should -Be @('Failed', 'Failed')
            $result.Output[0][0].Reason | Should -BeLike '*answer of OSV could not be read*'
            $result.Warnings.Count | Should -Be 1
        }

        It 'marks every key of the batch Failed when the answer has <Case>' -ForEach @(
            @{ Case = 'fewer results than queries'; Content = '{"results":[{}]}' }
            @{ Case = 'no results field'; Content = '{"other":[]}' }
            @{ Case = 'results that are not a list'; Content = '{"results":"none"}' }
            @{ Case = 'a JSON list instead of an object'; Content = '[{},{}]' }
            @{ Case = 'a JSON list around one answer object'; Content = '[{"results":[{},{}]}]' }
        ) {
            $script:content = $Content
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:content; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @((New-Key -Name 'glibc' -Version '2.36-9'), (New-Key -Name 'zlib' -Version '1:1.2.13.dfsg-1'))

            @($result.Output[0] | ForEach-Object { $_.Status }) | Should -Be @('Failed', 'Failed')
            $result.Output[0][0].Reason | Should -BeLike '*answer of OSV could not be read*'
        }

        It 'marks only the key Failed whose result has <Case>' -ForEach @(
            @{ Case = 'an ID with a slash'; Result = '{"vulns":[{"id":"DSA-1/../x"}]}' }
            @{ Case = 'an ID with a space'; Result = '{"vulns":[{"id":"DSA 1"}]}' }
            @{ Case = 'an empty ID'; Result = '{"vulns":[{"id":""}]}' }
            @{ Case = 'a vulnerability without ID'; Result = '{"vulns":[{"modified":"2026-12-05T17:03:40Z"}]}' }
            @{ Case = 'vulns that are not a list'; Result = '{"vulns":"DSA-1"}' }
            @{ Case = 'a token that is not text'; Result = '{"vulns":[],"next_page_token":5}' }
            @{ Case = 'a result that is not an object'; Result = '"none"' }
        ) {
            $script:content = "{""results"":[$Result,{""vulns"":[{""id"":""DSA-5514-1""}]}]}"
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:content; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @((New-Key -Name 'glibc' -Version '2.36-9'), (New-Key -Name 'zlib' -Version '1:1.2.13.dfsg-1'))

            $result.Output[0][0].Status | Should -BeExactly 'Failed'
            $result.Output[0][0].Reason | Should -BeLike '*answer of OSV could not be read*'
            $result.Output[0][1].Status | Should -BeExactly 'Fresh'
            $result.Output[0][1].VulnIds | Should -Be @('DSA-5514-1')
            $result.Warnings.Count | Should -Be 1
        }

        It 'never repeats a value from the answer in the reason' {
            $script:content = '{"results":[{"vulns":[{"id":"<script>alert(1)</script>"}]}]}'
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                @{ Content = $script:content; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9')

            $result.Output[0][0].Reason | Should -Not -BeLike '*script*'
            $result.Warnings[0].Message | Should -Not -BeLike '*script*'
        }
    }

    Context 'errors that are passed on' {
        It 'uses the answer and passes on a cache error written with it' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart {
                Write-Error -Message 'The cache file could not be written.' -ErrorId 'HeadStartCacheWriteFailed'
                @{ Content = '{"results":[{"vulns":[{"id":"DSA-5514-1"}]}]}'; Status = 'Fresh'; RetrievedAt = $script:now; FromCache = $false }
            }

            $result = Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9')

            $result.Output[0][0].Status | Should -BeExactly 'Fresh'
            $result.Output[0][0].VulnIds | Should -Be @('DSA-5514-1')
            $result.Errors.Count | Should -Be 1
            $result.Errors[0].Exception.Message | Should -BeLike '*cache file could not be written*'
        }

        It 'lets an exception that is not an HTTP failure stop the call' {
            Mock Invoke-HeadStartApiRequest -ModuleName HeadStart { throw 'a bug in the request layer' }

            { Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9') } | Should -Throw '*a bug in the request layer*'
        }
    }

    Context 'the result' {
        It 'returns one List of hashtables with exactly Key, Status, RetrievedAt, VulnIds and Reason' {
            $result = Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9')

            $result.Output.Count | Should -Be 1
            $result.Output[0][0].Keys | Sort-Object | Should -Be @('Key', 'Reason', 'RetrievedAt', 'Status', 'VulnIds')
            , $result.Output[0][0].VulnIds | Should -BeOfType ([string[]])
        }
    }

    Context 'invalid parameters' {
        It 'refuses a key without <Field>' -ForEach @(
            @{ Field = 'Ecosystem' }
            @{ Field = 'Name' }
            @{ Field = 'Version' }
        ) {
            $key = New-Key -Name 'glibc' -Version '2.36-9'
            $key[$Field] = ''

            { Invoke-QueryBatch -LookupKey @($key) } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses batch size <Size>, outside 1 to 1000' -ForEach @(
            @{ Size = 0 }
            @{ Size = 1001 }
        ) {
            { Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9') -BatchSize $Size } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'refuses an address that is not https' {
            { Invoke-QueryBatch -LookupKey @(New-Key -Name 'glibc' -Version '2.36-9') -ApiUrl 'http://osv.example.test' } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
