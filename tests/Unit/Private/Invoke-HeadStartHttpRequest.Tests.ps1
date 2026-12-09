# Tests for Invoke-HeadStartHttpRequest: one HTTP request with a time limit and retries.
# Invoke-WebRequest and Start-Sleep are mocked: no network, no waiting. The fake responses and
# errors copy what Invoke-WebRequest returned against a local test server.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStartHttpRequest' {
    BeforeAll {
        $script:uri = 'https://api.example.test/v1/query?package=openssl'
        $script:uriWithoutQuery = 'https://api.example.test/v1/query'
        $script:secret = 'TEST-ONLY-KEY-0000'

        <#
        .SYNOPSIS
            Test helper: a fake Invoke-WebRequest response.
        .DESCRIPTION
            Like the real one: StatusCode, Headers as a dictionary that ignores case and holds
            string arrays, and Content as text, or as bytes with -AsBytes (what Invoke-WebRequest
            returns for a response that is not text).
        .PARAMETER StatusCode
            The HTTP status code.
        .PARAMETER Content
            The body.
        .PARAMETER RetryAfter
            The Retry-After header value; left out when empty.
        .PARAMETER AsBytes
            Return the body as UTF-8 bytes.
        .EXAMPLE
            New-Response -StatusCode 429 -RetryAfter '7'
            A 429 response that asks to wait 7 seconds.
        #>
        function script:New-Response {
            param([int]$StatusCode = 200, [string]$Content = '{"vulns":[]}', [string]$RetryAfter, [switch]$AsBytes)

            $headers = [System.Collections.Generic.Dictionary[string, string[]]]::new([System.StringComparer]::OrdinalIgnoreCase)
            if ($RetryAfter) {
                $headers['Retry-After'] = @($RetryAfter)
            }
            $body = $Content
            if ($AsBytes) {
                $body = [System.Text.Encoding]::UTF8.GetBytes($Content)
            }
            [PSCustomObject]@{ StatusCode = $StatusCode; Headers = $headers; Content = $body }
        }

        <#
        .SYNOPSIS
            Test helper: the exception Invoke-WebRequest throws when its time limit is reached.
        .DESCRIPTION
            A TaskCanceledException with a TimeoutException inside, as seen against a server that
            never answers.
        .EXAMPLE
            throw (New-TimeoutError)
        #>
        function script:New-TimeoutError {
            [System.Threading.Tasks.TaskCanceledException]::new(
                'The request was canceled due to the configured HttpClient.Timeout of 30 seconds elapsing.',
                [System.TimeoutException]::new('A task was canceled.'))
        }

        <#
        .SYNOPSIS
            Test helper: the exception Invoke-WebRequest throws when no connection can be made.
        .PARAMETER Message
            The exception message.
        .EXAMPLE
            throw (New-ConnectError)
        #>
        function script:New-ConnectError {
            param([string]$Message = 'No connection could be made because the target machine actively refused it. (api.example.test:443)')
            [System.Net.Http.HttpRequestException]::new($Message)
        }

        <#
        .SYNOPSIS
            Test helper: the error Invoke-WebRequest writes for a redirect with -MaximumRedirection 0.
        .EXAMPLE
            throw (New-RedirectError)
        #>
        function script:New-RedirectError {
            [System.Management.Automation.ErrorRecord]::new(
                [System.InvalidOperationException]::new('Operation is not valid due to the current state of the object.'),
                'MaximumRedirectExceeded,Microsoft.PowerShell.Commands.InvokeWebRequestCommand',
                [System.Management.Automation.ErrorCategory]::InvalidOperation,
                $null)
        }

        <#
        .SYNOPSIS
            Test helper: sets what the mocked Invoke-WebRequest returns, one item per call.
        .DESCRIPTION
            A response is returned; an exception or error record is thrown. The last item is
            repeated when there are more calls than items.
        .PARAMETER Item
            The responses and errors, in order.
        .EXAMPLE
            Set-WebResult (New-Response -StatusCode 429), (New-Response)
        #>
        function script:Set-WebResult {
            param([object[]]$Item)
            $script:webResults = $Item
            $script:webCall = 0
        }

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStartHttpRequest inside the module and splits the streams.
        .DESCRIPTION
            Defaults: GET of $script:uri, 30 s time limit, 4 attempts, first delay 2 s, longest
            wait 120 s. Returns @{ Output; Errors; Verbose }.
        .PARAMETER Parameters
            Parameters that replace or add to the defaults.
        .EXAMPLE
            Invoke-Http -Parameters @{ MaxAttempts = 1 }
        #>
        function script:Invoke-Http {
            param([hashtable]$Parameters = @{})

            $all = @{ Uri = $script:uri; TimeoutSeconds = 30; MaxAttempts = 4; RetryDelaySeconds = 2; MaxRetryWaitSeconds = 120 }
            foreach ($key in $Parameters.Keys) {
                $all[$key] = $Parameters[$key]
            }

            $stream = InModuleScope HeadStart -Parameters @{ All = $all } {
                param($All)
                Invoke-HeadStartHttpRequest @All -Verbose 2>&1 4>&1
            }
            @{
                Output  = @($stream.Where({ $_ -isnot [System.Management.Automation.ErrorRecord] -and $_ -isnot [System.Management.Automation.VerboseRecord] }))
                Errors  = @($stream.Where({ $_ -is [System.Management.Automation.ErrorRecord] }))
                Verbose = @($stream.Where({ $_ -is [System.Management.Automation.VerboseRecord] }))
            }
        }
    }

    BeforeEach {
        Set-WebResult (New-Response)
        Mock -ModuleName HeadStart Invoke-WebRequest {
            $index = [Math]::Min($script:webCall, $script:webResults.Count - 1)
            $script:webCall++
            $item = $script:webResults[$index]
            if ($item -is [System.Exception] -or $item -is [System.Management.Automation.ErrorRecord]) {
                throw $item
            }
            $item
        }
        Mock -ModuleName HeadStart Start-Sleep { }
    }

    Context 'a successful request' {
        It 'returns the body of a 200 response, as text' {
            $result = Invoke-Http

            $result.Output | Should -Be '{"vulns":[]}'
            $result.Output[0] | Should -BeOfType [string]
            $result.Errors | Should -BeNullOrEmpty
        }

        It 'sends one request, with the time limit, without following redirects and without its own retries' {
            $null = Invoke-Http

            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                $Uri -eq $script:uri -and $Method -eq 'Get' -and $SkipHttpErrorCheck -and
                $MaximumRedirection -eq 0 -and $ConnectionTimeoutSeconds -eq 30 -and
                $OperationTimeoutSeconds -eq 30 -and $ErrorAction -eq 'Stop' -and
                -not $PSBoundParameters.ContainsKey('MaximumRetryCount')
            }
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
        }

        It 'accepts any 2xx status, such as 204 with an empty body' {
            Set-WebResult (New-Response -StatusCode 204 -Content '')

            $result = Invoke-Http

            $result.Output | Should -Be ''
            $result.Errors | Should -BeNullOrEmpty
        }

        It 'decodes a body that Invoke-WebRequest returns as bytes as UTF-8' {
            Set-WebResult (New-Response -Content ('{"name":"caf' + [char]0xE9 + '"}') -AsBytes)

            $result = Invoke-Http

            $result.Output | Should -Be ('{"name":"caf' + [char]0xE9 + '"}')
        }

        It 'sends a POST body as UTF-8 JSON' {
            $null = Invoke-Http -Parameters @{ Method = 'Post'; Body = '{"package":"openssl"}' }

            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'Post' -and $Body -eq '{"package":"openssl"}' -and $ContentType -eq 'application/json; charset=utf-8'
            }
        }

        It 'passes the headers on' {
            $null = Invoke-Http -Parameters @{ Headers = @{ apiKey = $script:secret } }

            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                $Headers['apiKey'] -eq $script:secret
            }
        }
    }

    Context 'HTTP 429, too many requests' {
        It 'waits the Retry-After seconds and tries again' {
            Set-WebResult (New-Response -StatusCode 429 -RetryAfter '7'), (New-Response)

            $result = Invoke-Http

            $result.Output | Should -Be '{"vulns":[]}'
            $result.Errors | Should -BeNullOrEmpty
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 2 -Exactly
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 7 }
        }

        It 'waits the doubling delay when there is no Retry-After header' {
            Set-WebResult (New-Response -StatusCode 429), (New-Response -StatusCode 429), (New-Response)

            $result = Invoke-Http

            $result.Output | Should -Be '{"vulns":[]}'
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 2 }
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 4 }
        }

        It 'stops after MaxAttempts with HeadStartHttpRateLimited when every answer is 429' {
            Set-WebResult (New-Response -StatusCode 429)

            $result = Invoke-Http

            $result.Output | Should -BeNullOrEmpty
            $result.Errors.Count | Should -Be 1
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpRateLimited*'
            $result.Errors[0].CategoryInfo.Category | Should -Be 'LimitsExceeded'
            $result.Errors[0].Exception.Message | Should -Match '429'
            $result.Errors[0].Exception.Message | Should -Match '4 attempt'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 4 -Exactly
            # No wait after the last attempt.
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 3 -Exactly
        }

        It 'stops at once when the server asks to wait longer than MaxRetryWaitSeconds' {
            Set-WebResult (New-Response -StatusCode 429 -RetryAfter '3600')

            $result = Invoke-Http

            $result.Output | Should -BeNullOrEmpty
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpRateLimited*'
            $result.Errors[0].Exception.Message | Should -Match 'HttpMaxRetryWaitSeconds'
            $result.Errors[0].Exception.Message | Should -Match '120'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
        }

        It 'writes a verbose message per failed attempt with the wait' {
            Set-WebResult (New-Response -StatusCode 429 -RetryAfter '7'), (New-Response)

            $result = Invoke-Http

            $result.Verbose.Message | Should -Contain 'Attempt 1 of 4 for https://api.example.test/v1/query failed: HTTP 429. Waiting 7 second(s) before the next attempt.'
        }
    }

    Context 'server errors' {
        It 'tries again after HTTP <StatusCode>' -ForEach @(
            @{ StatusCode = 500 }
            @{ StatusCode = 502 }
            @{ StatusCode = 503 }
            @{ StatusCode = 504 }
        ) {
            Set-WebResult (New-Response -StatusCode $StatusCode), (New-Response)

            $result = Invoke-Http

            $result.Output | Should -Be '{"vulns":[]}'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 2 -Exactly
        }

        It 'uses the Retry-After of a 503 too' {
            Set-WebResult (New-Response -StatusCode 503 -RetryAfter '5'), (New-Response)

            $null = Invoke-Http

            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 5 }
        }

        It 'stops after MaxAttempts with HeadStartHttpServerError' {
            Set-WebResult (New-Response -StatusCode 503)

            $result = Invoke-Http

            $result.Output | Should -BeNullOrEmpty
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpServerError*'
            $result.Errors[0].CategoryInfo.Category | Should -Be 'ResourceUnavailable'
            $result.Errors[0].Exception.Message | Should -Match '503'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 4 -Exactly
        }
    }

    Context 'time-outs and connection failures' {
        It 'tries again after a time-out' {
            Set-WebResult (New-TimeoutError), (New-Response)

            $result = Invoke-Http

            $result.Output | Should -Be '{"vulns":[]}'
            $result.Errors | Should -BeNullOrEmpty
        }

        It 'stops after MaxAttempts with HeadStartHttpTimedOut' {
            Set-WebResult (New-TimeoutError)

            $result = Invoke-Http

            $result.Output | Should -BeNullOrEmpty
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpTimedOut*'
            $result.Errors[0].CategoryInfo.Category | Should -Be 'OperationTimeout'
            $result.Errors[0].Exception.Message | Should -Match '30 second'
            $result.Errors[0].Exception.Message | Should -Match 'HttpTimeoutSeconds'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 4 -Exactly
        }

        It 'tries again after a connection failure' {
            Set-WebResult (New-ConnectError), (New-Response)

            (Invoke-Http).Output | Should -Be '{"vulns":[]}'
        }

        It 'stops after MaxAttempts with HeadStartHttpConnectFailed and the reason' {
            Set-WebResult (New-ConnectError)

            $result = Invoke-Http

            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpConnectFailed*'
            $result.Errors[0].CategoryInfo.Category | Should -Be 'ConnectionError'
            $result.Errors[0].Exception.Message | Should -Match 'actively refused'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 4 -Exactly
        }

        It 'shows the reason as one short line without control characters' {
            $long = "bad`e[31m line`nsecond line " + ('x' * 300)
            Set-WebResult (New-ConnectError -Message $long)

            $message = (Invoke-Http).Errors[0].Exception.Message

            $message | Should -Not -Match '\p{Cc}'
            $message | Should -Match '\.\.\.'
            $message.Length | Should -BeLessThan 600
        }
    }

    Context 'answers that are not tried again' {
        It 'stops at once with HeadStartHttpRequestFailed after HTTP <StatusCode>' -ForEach @(
            @{ StatusCode = 400 }
            @{ StatusCode = 401 }
            @{ StatusCode = 403 }
            @{ StatusCode = 404 }
            @{ StatusCode = 501 }
        ) {
            Set-WebResult (New-Response -StatusCode $StatusCode -Content 'error page')

            $result = Invoke-Http

            $result.Output | Should -BeNullOrEmpty
            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpRequestFailed*'
            $result.Errors[0].CategoryInfo.Category | Should -Be 'InvalidResult'
            $result.Errors[0].Exception.Message | Should -Match "HTTP $StatusCode"
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
        }

        It 'stops at once with HeadStartHttpRequestFailed when the server redirects' {
            Set-WebResult (New-RedirectError)

            $result = Invoke-Http

            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpRequestFailed*'
            $result.Errors[0].Exception.Message | Should -Match 'redirect'
            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly
        }

        It 'sends one request and never waits with MaxAttempts 1' {
            Set-WebResult (New-Response -StatusCode 503)

            $result = Invoke-Http -Parameters @{ MaxAttempts = 1 }

            $result.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartHttpServerError*'
            $result.Errors[0].Exception.Message | Should -Match '1 attempt'
            Should -Invoke -ModuleName HeadStart Start-Sleep -Times 0 -Exactly
        }

        It 'lets any other exception through, because it is not an HTTP problem' {
            Set-WebResult ([System.ArgumentException]::new('unexpected problem'))

            { Invoke-Http } | Should -Throw '*unexpected problem*'
        }
    }

    Context 'what the errors show' {
        It 'names the address without its query in the message and as the target' {
            Set-WebResult (New-Response -StatusCode 404)

            $errorRecord = (Invoke-Http).Errors[0]

            $errorRecord.TargetObject | Should -Be $script:uriWithoutQuery
            $errorRecord.Exception.Message | Should -Not -Match 'package=openssl'
        }

        It 'turns off the debug output of Invoke-WebRequest, which lists every request header' {
            $null = Invoke-Http -Parameters @{ Headers = @{ apiKey = $script:secret } }

            Should -Invoke -ModuleName HeadStart Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
                # $Debug is $null when -Debug was not passed, and an off switch for -Debug:$false.
                $null -ne $Debug -and -not $Debug
            }
        }

        It 'never shows a header value in the output, errors or verbose messages: <Name>' -ForEach @(
            @{ Name = 'success'; Results = { , @(New-Response) } }
            @{ Name = 'always 429'; Results = { , @(New-Response -StatusCode 429 -RetryAfter '1') } }
            @{ Name = 'always 503'; Results = { , @(New-Response -StatusCode 503) } }
            @{ Name = 'time-out'; Results = { , @(New-TimeoutError) } }
            @{ Name = 'connection failure'; Results = { , @(New-ConnectError) } }
            @{ Name = 'HTTP 401'; Results = { , @(New-Response -StatusCode 401) } }
            @{ Name = 'redirect'; Results = { , @(New-RedirectError) } }
        ) {
            Set-WebResult (& $Results)

            $result = Invoke-Http -Parameters @{ Headers = @{ apiKey = $script:secret } }

            # ForEach-Object instead of .Message: under strict mode, .Message on an empty list fails.
            $everything = @($result.Output) + @($result.Errors | ForEach-Object { $_.Exception.Message; "$($_.TargetObject)" }) + @($result.Verbose | ForEach-Object { $_.Message })
            ($everything -join "`n") | Should -Not -Match ([regex]::Escape($script:secret))
        }
    }

    Context 'parameter validation' {
        It 'refuses the address <Address>' -ForEach @(
            @{ Address = 'http://api.example.test/v1/query' }
            @{ Address = 'ftp://api.example.test/file' }
            @{ Address = '/v1/query' }
        ) {
            { Invoke-Http -Parameters @{ Uri = $Address } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter 'Uri'*"
        }

        It 'refuses the method Put' {
            { Invoke-Http -Parameters @{ Method = 'Put' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter 'Method'*"
        }

        It 'refuses a body with GET' {
            { Invoke-Http -Parameters @{ Body = '{}' } } | Should -Throw '*Body*Post*'
        }

        It 'refuses <Name> <Value>' -ForEach @(
            @{ Name = 'TimeoutSeconds'; Value = 0 }
            @{ Name = 'TimeoutSeconds'; Value = 301 }
            @{ Name = 'MaxAttempts'; Value = 0 }
            @{ Name = 'MaxAttempts'; Value = 11 }
            @{ Name = 'RetryDelaySeconds'; Value = 0 }
            @{ Name = 'RetryDelaySeconds'; Value = 61 }
            @{ Name = 'MaxRetryWaitSeconds'; Value = 0 }
            @{ Name = 'MaxRetryWaitSeconds'; Value = 3601 }
        ) {
            { Invoke-Http -Parameters @{ $Name = $Value } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Name'*"
        }
    }
}
