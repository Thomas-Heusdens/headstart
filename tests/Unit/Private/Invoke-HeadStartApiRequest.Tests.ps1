# Tests for Invoke-HeadStartApiRequest: one request to a data source through the cache.
# The cache functions run for real in TestDrive; the HTTP request, the rate limit and the clock
# are mocked, so nothing goes over the network and nothing waits.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartApiRequest' {
    BeforeAll {
        $script:now = [datetime]::new(2026, 12, 9, 12, 0, 0, [System.DateTimeKind]::Utc)
        $script:uri = 'https://api.example.test/v1/query'
        $script:requestBody = '{"package":{"name":"openssl","ecosystem":"Debian:12"},"version":"3.0.15-1~deb12u1"}'
        $script:answer = '{"vulns":[{"id":"DSA-5514-1"}]}'

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartApiRequest inside the module and returns all streams.
        .PARAMETER Parameters
            Parameters that replace or add to the defaults.
        .EXAMPLE
            Invoke-Api -Parameters @{ Method = 'Get' }
        #>
        function script:Invoke-Api {
            param([hashtable]$Parameters = @{})

            $all = @{
                Source                      = 'OSV'
                Method                      = 'Post'
                Uri                         = $script:uri
                Body                        = $script:requestBody
                MinimumIntervalMilliseconds = 0
                CachePath                   = $script:cachePath
                CacheMaxAgeHours            = 24
                TimeoutSeconds              = 30
                MaxAttempts                 = 4
                RetryDelaySeconds           = 2
                MaxRetryWaitSeconds         = 120
            }
            foreach ($key in $Parameters.Keys) {
                $all[$key] = $Parameters[$key]
            }

            InModuleScope HeadStart -Parameters @{ All = $all } {
                param($All)
                Invoke-HeadStartApiRequest @All 2>&1 3>&1
            }
        }

        <#
        .SYNOPSIS
            Test helper: splits the output of Invoke-Api into result, errors and warnings.
        .PARAMETER Output
            The output of Invoke-Api.
        .EXAMPLE
            $split = Split-Output (Invoke-Api)
        #>
        function script:Split-Output {
            param([object[]]$Output)
            @{
                Result   = @($Output | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] -and $_ -isnot [System.Management.Automation.WarningRecord] })
                Errors   = @($Output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                Warnings = @($Output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
            }
        }

        <#
        .SYNOPSIS
            Test helper: saves an answer in the cache for the default request.
        .PARAMETER HoursAgo
            Age of the saved answer in hours.
        .PARAMETER Content
            The saved answer.
        .EXAMPLE
            Set-Cached -HoursAgo 2
        #>
        function script:Set-Cached {
            param([double]$HoursAgo, [string]$Content = 'cached answer')

            InModuleScope HeadStart -Parameters @{ CachePath = $script:cachePath; Uri = $script:uri; Body = $script:requestBody; Content = $Content; RetrievedAt = $script:now.AddHours(-$HoursAgo) } {
                param($CachePath, $Uri, $Body, $Content, $RetrievedAt)
                $file = Get-HeadStartCacheFile -CachePath $CachePath -Source 'OSV' -Method Post -Uri $Uri -Body $Body
                Save-HeadStartCacheEntry -Path $file -Content $Content -RetrievedAt $RetrievedAt
            }
        }

        <#
        .SYNOPSIS
            Test helper: the content of the cache file of the default request.
        .EXAMPLE
            Get-Cached
        #>
        function script:Get-Cached {
            InModuleScope HeadStart -Parameters @{ CachePath = $script:cachePath; Uri = $script:uri; Body = $script:requestBody } {
                param($CachePath, $Uri, $Body)
                $file = Get-HeadStartCacheFile -CachePath $CachePath -Source 'OSV' -Method Post -Uri $Uri -Body $Body
                Get-HeadStartCacheEntry -Path $file -MaxAgeHours 720
            }
        }

        <#
        .SYNOPSIS
            Test helper: makes the mocked HTTP request fail with the given error ID.
        .PARAMETER ErrorId
            The ID of the error Invoke-HeadStartHttpRequest writes.
        .EXAMPLE
            Set-HttpFailure 'HeadStartHttpTimedOut'
        #>
        function script:Set-HttpFailure {
            param([string]$ErrorId)
            $script:httpErrorId = $ErrorId
            Mock -ModuleName HeadStart Invoke-HeadStartHttpRequest {
                Write-Error -Message "The request to https://api.example.test/v1/query failed after 4 attempt(s): it failed. Try again later." -ErrorId $script:httpErrorId -Category ResourceUnavailable -TargetObject 'https://api.example.test/v1/query'
            }
        }
    }

    BeforeEach {
        $script:cachePath = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        Mock -ModuleName HeadStart Get-Date { $script:now }
        Mock -ModuleName HeadStart Wait-HeadStartRateLimit { }
        Mock -ModuleName HeadStart Invoke-HeadStartHttpRequest { $script:answer }
    }

    Context 'without a fresh answer in the cache' {
        It 'asks the data source and returns the answer as Fresh' {
            $split = Split-Output (Invoke-Api)

            $split.Errors | Should -BeNullOrEmpty
            $split.Warnings | Should -BeNullOrEmpty
            $split.Result.Count | Should -Be 1
            $result = $split.Result[0]
            $result | Should -BeOfType [hashtable]
            @($result.Keys | Sort-Object) -join ',' | Should -Be 'Content,FromCache,RetrievedAt,Status'
            $result.Content | Should -BeExactly $script:answer
            $result.Status | Should -Be 'Fresh'
            $result.FromCache | Should -BeFalse
            $result.RetrievedAt | Should -Be $script:now
        }

        It 'passes the request and the HTTP settings on' {
            $null = Invoke-Api -Parameters @{ Headers = @{ apiKey = 'test-value' }; TimeoutSeconds = 10; MaxAttempts = 3; RetryDelaySeconds = 5; MaxRetryWaitSeconds = 60 }

            Should -Invoke -ModuleName HeadStart Invoke-HeadStartHttpRequest -Times 1 -Exactly -ParameterFilter {
                $Uri -eq 'https://api.example.test/v1/query' -and $Method -eq 'Post' -and $Body -eq $script:requestBody -and
                $Headers['apiKey'] -eq 'test-value' -and $TimeoutSeconds -eq 10 -and $MaxAttempts -eq 3 -and
                $RetryDelaySeconds -eq 5 -and $MaxRetryWaitSeconds -eq 60
            }
        }

        It 'sends a GET request without a body' {
            $null = Invoke-Api -Parameters @{ Method = 'Get'; Body = $null; Uri = 'https://api.example.test/v1/vulns/DSA-5514-1' }

            Should -Invoke -ModuleName HeadStart Invoke-HeadStartHttpRequest -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'Get' -and [string]::IsNullOrEmpty($Body)
            }
        }

        It 'waits for the rate limit of the source before the request' {
            $null = Invoke-Api -Parameters @{ Source = 'NVD'; MinimumIntervalMilliseconds = 6000 }

            Should -Invoke -ModuleName HeadStart Wait-HeadStartRateLimit -Times 1 -Exactly -ParameterFilter {
                $Source -eq 'NVD' -and $MinimumIntervalMilliseconds -eq 6000
            }
        }

        It 'saves the answer in the cache with the time it arrived' {
            $null = Invoke-Api

            $cached = Get-Cached
            $cached.Content | Should -BeExactly $script:answer
            $cached.RetrievedAt | Should -Be $script:now
        }

        It 'replaces an old answer in the cache' {
            Set-Cached -HoursAgo 30

            $result = (Split-Output (Invoke-Api)).Result[0]

            $result.Content | Should -BeExactly $script:answer
            $result.FromCache | Should -BeFalse
            (Get-Cached).Content | Should -BeExactly $script:answer
        }

        It 'returns the answer when the request function caught an error itself, as after a time-out and a retry' {
            Mock -ModuleName HeadStart Invoke-HeadStartHttpRequest {
                try {
                    Write-Error -Message 'first attempt timed out' -ErrorAction Stop
                } catch {
                    Write-Verbose 'caught'
                }
                $script:answer
            }

            $split = Split-Output (Invoke-Api)

            $split.Errors | Should -BeNullOrEmpty
            $split.Result[0].Content | Should -BeExactly $script:answer
            $split.Result[0].Status | Should -Be 'Fresh'
        }

        It 'returns nothing but the error when the caller stops on errors' {
            Set-HttpFailure 'HeadStartHttpTimedOut'

            $result = InModuleScope HeadStart -Parameters @{ CachePath = $script:cachePath; Uri = $script:uri } {
                param($CachePath, $Uri)
                $ErrorActionPreference = 'Stop'
                try {
                    Invoke-HeadStartApiRequest -Source 'OSV' -Method Get -Uri $Uri -MinimumIntervalMilliseconds 0 -CachePath $CachePath -CacheMaxAgeHours 24 -TimeoutSeconds 30 -MaxAttempts 4 -RetryDelaySeconds 2 -MaxRetryWaitSeconds 120
                } catch {
                    "stopped: $($_.FullyQualifiedErrorId)"
                }
            }

            $result | Should -BeLike 'stopped: HeadStartHttpTimedOut,*'
        }

        It 'returns an empty answer as an answer' {
            Mock -ModuleName HeadStart Invoke-HeadStartHttpRequest { '' }

            $split = Split-Output (Invoke-Api)

            $split.Errors | Should -BeNullOrEmpty
            $split.Result[0].Content | Should -BeExactly ''
        }

        It 'still returns the answer when the cache cannot be written, with the cache error' {
            # A file where the cache folder should be.
            Set-Content -LiteralPath $script:cachePath -Value 'not a folder'

            $split = Split-Output (Invoke-Api)

            $split.Result[0].Content | Should -BeExactly $script:answer
            $split.Errors.Count | Should -Be 1
            $split.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCacheWriteFailed,*'
        }
    }

    Context 'with a fresh answer in the cache' {
        It 'returns the saved answer without a request or a wait' {
            Set-Cached -HoursAgo 2

            $result = (Split-Output (Invoke-Api)).Result[0]

            $result.Content | Should -BeExactly 'cached answer'
            $result.Status | Should -Be 'Fresh'
            $result.FromCache | Should -BeTrue
            $result.RetrievedAt | Should -Be $script:now.AddHours(-2)
            Should -Invoke -ModuleName HeadStart Invoke-HeadStartHttpRequest -Times 0 -Exactly
            Should -Invoke -ModuleName HeadStart Wait-HeadStartRateLimit -Times 0 -Exactly
        }

        It 'asks again when CacheMaxAgeHours is shorter than the age of the answer' {
            Set-Cached -HoursAgo 2

            $result = (Split-Output (Invoke-Api -Parameters @{ CacheMaxAgeHours = 1 })).Result[0]

            $result.FromCache | Should -BeFalse
            Should -Invoke -ModuleName HeadStart Invoke-HeadStartHttpRequest -Times 1 -Exactly
        }
    }

    Context 'when the data source cannot be reached' {
        It 'returns an old answer as Stale with a warning when the request fails with <ErrorId>' -ForEach @(
            @{ ErrorId = 'HeadStartHttpTimedOut' }
            @{ ErrorId = 'HeadStartHttpConnectFailed' }
            @{ ErrorId = 'HeadStartHttpServerError' }
            @{ ErrorId = 'HeadStartHttpRateLimited' }
        ) {
            Set-Cached -HoursAgo 30
            Set-HttpFailure $ErrorId

            $split = Split-Output (Invoke-Api)

            $split.Errors | Should -BeNullOrEmpty
            $split.Result.Count | Should -Be 1
            $result = $split.Result[0]
            $result.Content | Should -BeExactly 'cached answer'
            $result.Status | Should -Be 'Stale'
            $result.FromCache | Should -BeTrue
            $result.RetrievedAt | Should -Be $script:now.AddHours(-30)
            $split.Warnings.Count | Should -Be 1
            $split.Warnings[0] | Should -Be 'OSV could not be reached: The request to https://api.example.test/v1/query failed after 4 attempt(s): it failed. Try again later. HeadStart uses the saved answer from 2026-12-08 06:00:00Z instead.'
        }

        It 'writes the error and returns nothing when there is no saved answer' {
            Set-HttpFailure 'HeadStartHttpTimedOut'

            $split = Split-Output (Invoke-Api)

            $split.Result | Should -BeNullOrEmpty
            $split.Warnings | Should -BeNullOrEmpty
            $split.Errors.Count | Should -Be 1
            $split.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpTimedOut,*'
            $split.Errors[0].TargetObject | Should -Be 'https://api.example.test/v1/query'
        }
    }

    Context 'when the data source refuses the request' {
        It 'writes the error and does not use an old answer' {
            Set-Cached -HoursAgo 30
            Set-HttpFailure 'HeadStartHttpRequestFailed'

            $split = Split-Output (Invoke-Api)

            $split.Result | Should -BeNullOrEmpty
            $split.Warnings | Should -BeNullOrEmpty
            $split.Errors.Count | Should -Be 1
            $split.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpRequestFailed,*'
        }

        It 'keeps the old answer in the cache' {
            Set-Cached -HoursAgo 30
            Set-HttpFailure 'HeadStartHttpRequestFailed'

            $null = Invoke-Api

            (Get-Cached).Content | Should -BeExactly 'cached answer'
        }
    }

    It 'passes an exception that is not an HTTP failure on' {
        Mock -ModuleName HeadStart Invoke-HeadStartHttpRequest { throw [System.InvalidOperationException]::new('a bug') }

        { Invoke-Api } | Should -Throw -ExceptionType ([System.InvalidOperationException])
    }

    It 'never puts a header value in any output' {
        Set-Cached -HoursAgo 30
        Set-HttpFailure 'HeadStartHttpTimedOut'

        $output = InModuleScope HeadStart -Parameters @{ CachePath = $script:cachePath; Uri = $script:uri; Body = $script:requestBody } {
            param($CachePath, $Uri, $Body)
            Invoke-HeadStartApiRequest -Source 'OSV' -Method Post -Uri $Uri -Body $Body -Headers @{ apiKey = 'test-header-value' } -MinimumIntervalMilliseconds 0 -CachePath $CachePath -CacheMaxAgeHours 24 -TimeoutSeconds 30 -MaxAttempts 4 -RetryDelaySeconds 2 -MaxRetryWaitSeconds 120 -Verbose *>&1
        }

        ($output | Out-String) | Should -Not -BeLike '*test-header-value*'
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an invalid source name'; Parameter = 'Source'; Value = '../OSV' }
        @{ Name = 'the method Put'; Parameter = 'Method'; Value = 'Put' }
        @{ Name = 'an http address'; Parameter = 'Uri'; Value = 'http://api.example.test/v1/query' }
        @{ Name = 'a negative gap'; Parameter = 'MinimumIntervalMilliseconds'; Value = -1 }
        @{ Name = 'an empty cache folder'; Parameter = 'CachePath'; Value = '' }
        @{ Name = 'CacheMaxAgeHours 0'; Parameter = 'CacheMaxAgeHours'; Value = 0 }
        @{ Name = 'TimeoutSeconds 0'; Parameter = 'TimeoutSeconds'; Value = 0 }
        @{ Name = 'MaxAttempts 11'; Parameter = 'MaxAttempts'; Value = 11 }
        @{ Name = 'RetryDelaySeconds 0'; Parameter = 'RetryDelaySeconds'; Value = 0 }
        @{ Name = 'MaxRetryWaitSeconds 3601'; Parameter = 'MaxRetryWaitSeconds'; Value = 3601 }
    ) {
        { Invoke-Api -Parameters @{ $Parameter = $Value } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Parameter'*"
    }
}
