# Tests for Get-HeadStartCacheEntry: reads one saved answer back and says whether it is still fresh.
# Cache files are written in TestDrive; Get-Date is mocked so the current time is fixed.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartCacheEntry' {
    BeforeAll {
        $script:now = [datetime]::new(2026, 12, 9, 12, 0, 0, [System.DateTimeKind]::Utc)
        $script:content = '{"id":"DSA-5514-1","summary":"glibc - security update"}'

        <#
        .SYNOPSIS
            Test helper: writes a cache file with the given text.
        .PARAMETER Text
            The full text of the file.
        .EXAMPLE
            Set-CacheText '{"RetrievedAt":"2026-12-09T10:00:00.0000000Z","Content":"x"}'
        #>
        function script:Set-CacheText {
            param([AllowEmptyString()][string]$Text)
            [System.IO.File]::WriteAllText($script:file, $Text)
        }

        <#
        .SYNOPSIS
            Test helper: writes a valid cache file retrieved the given number of hours before now.
        .PARAMETER HoursAgo
            Age of the saved answer in hours.
        .EXAMPLE
            Set-CacheEntry -HoursAgo 2
        #>
        function script:Set-CacheEntry {
            param([double]$HoursAgo)
            $retrievedAt = $script:now.AddHours(-$HoursAgo).ToString('o', [cultureinfo]::InvariantCulture)
            Set-CacheText (@{ RetrievedAt = $retrievedAt; Content = $script:content } | ConvertTo-Json -Compress)
        }

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartCacheEntry inside the module and returns all streams.
        .PARAMETER MaxAgeHours
            Hours an answer stays fresh.
        .EXAMPLE
            Invoke-Get -MaxAgeHours 24
        #>
        function script:Invoke-Get {
            param([int]$MaxAgeHours = 24)

            InModuleScope HeadStart -Parameters @{ Path = $script:file; MaxAgeHours = $MaxAgeHours } {
                param($Path, $MaxAgeHours)
                Get-HeadStartCacheEntry -Path $Path -MaxAgeHours $MaxAgeHours 3>&1
            }
        }

        <#
        .SYNOPSIS
            Test helper: splits the output of Invoke-Get into result and warnings.
        .PARAMETER Output
            The output of Invoke-Get.
        .EXAMPLE
            $split = Split-Output (Invoke-Get)
        #>
        function script:Split-Output {
            param([object[]]$Output)
            @{
                Result   = @($Output | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })
                Warnings = @($Output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
            }
        }
    }

    BeforeEach {
        $script:file = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N') + '.json')
        Mock -ModuleName HeadStart Get-Date { $script:now }
    }

    Context 'with a valid cache file' {
        It 'returns the content, the time it arrived, its age and IsFresh' {
            Set-CacheEntry -HoursAgo 2

            $split = Split-Output (Invoke-Get)

            $split.Warnings | Should -BeNullOrEmpty
            $split.Result.Count | Should -Be 1
            $entry = $split.Result[0]
            $entry | Should -BeOfType [hashtable]
            @($entry.Keys | Sort-Object) -join ',' | Should -Be 'Age,Content,IsFresh,RetrievedAt'
            $entry.Content | Should -BeExactly $script:content
            $entry.RetrievedAt | Should -Be $script:now.AddHours(-2)
            $entry.RetrievedAt.Kind | Should -Be 'Utc'
            $entry.Age | Should -Be ([timespan]::FromHours(2))
            $entry.IsFresh | Should -BeTrue
        }

        It 'reports an answer older than MaxAgeHours as not fresh, but still returns it' {
            Set-CacheEntry -HoursAgo 30

            $entry = (Split-Output (Invoke-Get -MaxAgeHours 24)).Result[0]

            $entry.IsFresh | Should -BeFalse
            $entry.Content | Should -BeExactly $script:content
            $entry.Age | Should -Be ([timespan]::FromHours(30))
        }

        It 'reports an answer of exactly MaxAgeHours as not fresh' {
            Set-CacheEntry -HoursAgo 24

            (Split-Output (Invoke-Get -MaxAgeHours 24)).Result[0].IsFresh | Should -BeFalse
        }

        It 'reports an answer just younger than MaxAgeHours as fresh' {
            Set-CacheEntry -HoursAgo 23.99

            (Split-Output (Invoke-Get -MaxAgeHours 24)).Result[0].IsFresh | Should -BeTrue
        }

        It 'reports an answer from the future as not fresh, without a warning' {
            # The clock was set back after the answer was saved: its age is unknown.
            Set-CacheEntry -HoursAgo -5

            $split = Split-Output (Invoke-Get)

            $split.Result[0].IsFresh | Should -BeFalse
            $split.Warnings | Should -BeNullOrEmpty
        }

        It 'reads a time with an offset as UTC' {
            Set-CacheText ('{"RetrievedAt":"2026-12-09T12:00:00.0000000+02:00","Content":"x"}')

            $entry = (Split-Output (Invoke-Get)).Result[0]

            $entry.RetrievedAt | Should -Be $script:now.AddHours(-2)
            $entry.RetrievedAt.Kind | Should -Be 'Utc'
        }

        It 'returns an empty answer' {
            Set-CacheText '{"RetrievedAt":"2026-12-09T11:00:00.0000000Z","Content":""}'

            (Split-Output (Invoke-Get)).Result[0].Content | Should -BeExactly ''
        }

        It 'reads a file that Save-HeadStartCacheEntry wrote' {
            InModuleScope HeadStart -Parameters @{ Path = $script:file; Content = $script:content; RetrievedAt = $script:now.AddHours(-1) } {
                param($Path, $Content, $RetrievedAt)
                Save-HeadStartCacheEntry -Path $Path -Content $Content -RetrievedAt $RetrievedAt
            }

            $entry = (Split-Output (Invoke-Get)).Result[0]

            $entry.Content | Should -BeExactly $script:content
            $entry.Age | Should -Be ([timespan]::FromHours(1))
        }
    }

    Context 'without a cache file' {
        It 'returns nothing and writes no warning when the file does not exist' {
            $split = Split-Output (Invoke-Get)

            $split.Result | Should -BeNullOrEmpty
            $split.Warnings | Should -BeNullOrEmpty
        }

        It 'returns nothing when the path is a folder' {
            New-Item -ItemType Directory -Path $script:file | Out-Null

            (Split-Output (Invoke-Get)).Result | Should -BeNullOrEmpty
        }
    }

    Context 'with a damaged cache file' {
        It 'returns nothing and warns when <Name>' -ForEach @(
            @{ Name = 'the file is empty'; Text = ''; Reason = 'the file is empty' }
            @{ Name = 'the file is not JSON'; Text = '{"RetrievedAt":"2026-12-09T11:00:00.0000000Z","Content":"x"'; Reason = 'it is not valid JSON' }
            @{ Name = 'the JSON is not an object'; Text = '["2026-12-09T11:00:00.0000000Z","x"]'; Reason = 'it is not a JSON object' }
            @{ Name = 'RetrievedAt is missing'; Text = '{"Content":"x"}'; Reason = 'RetrievedAt is missing or is not text' }
            @{ Name = 'Content is missing'; Text = '{"RetrievedAt":"2026-12-09T11:00:00.0000000Z"}'; Reason = 'Content is missing or is not text' }
            @{ Name = 'Content is not text'; Text = '{"RetrievedAt":"2026-12-09T11:00:00.0000000Z","Content":{"id":"x"}}'; Reason = 'Content is missing or is not text' }
            @{ Name = 'Content is null'; Text = '{"RetrievedAt":"2026-12-09T11:00:00.0000000Z","Content":null}'; Reason = 'Content is missing or is not text' }
            @{ Name = 'RetrievedAt is not a time'; Text = '{"RetrievedAt":"yesterday","Content":"x"}'; Reason = 'RetrievedAt is not an ISO 8601 time with a time zone' }
            @{ Name = 'RetrievedAt has no time zone'; Text = '{"RetrievedAt":"2026-12-09T11:00:00.0000000","Content":"x"}'; Reason = 'RetrievedAt is not an ISO 8601 time with a time zone' }
            @{ Name = 'RetrievedAt is a number'; Text = '{"RetrievedAt":20261209,"Content":"x"}'; Reason = 'RetrievedAt is missing or is not text' }
        ) {
            Set-CacheText $Text

            $split = Split-Output (Invoke-Get)

            $split.Result | Should -BeNullOrEmpty
            $split.Warnings.Count | Should -Be 1
            $split.Warnings[0] | Should -Be "Cache file '$($script:file)' is damaged and is not used: $Reason. HeadStart asks the data source again."
        }

        It 'returns nothing and warns when the file cannot be read' {
            Set-CacheEntry -HoursAgo 1
            Mock -ModuleName HeadStart Get-Content { throw [System.IO.IOException]::new('The file is in use by another process.') }

            $split = Split-Output (Invoke-Get)

            $split.Result | Should -BeNullOrEmpty
            $split.Warnings.Count | Should -Be 1
            $split.Warnings[0] | Should -Be "Cache file '$($script:file)' could not be read and is not used: The file is in use by another process. HeadStart asks the data source again."
        }

        It 'never puts the content of a damaged file in the warning' {
            Set-CacheText '{"RetrievedAt":"yesterday","Content":"secret-looking-answer-text"}'

            (Split-Output (Invoke-Get)).Warnings | Should -Not -BeLike '*secret-looking-answer-text*'
        }
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an empty path'; Parameter = 'Path'; Value = '' }
        @{ Name = 'a relative path'; Parameter = 'Path'; Value = 'cache/OSV/a.json' }
        @{ Name = 'MaxAgeHours 0'; Parameter = 'MaxAgeHours'; Value = 0 }
        @{ Name = 'MaxAgeHours 721'; Parameter = 'MaxAgeHours'; Value = 721 }
    ) {
        {
            InModuleScope HeadStart -Parameters @{ Parameter = $Parameter; Value = $Value } {
                param($Parameter, $Value)
                $parameters = @{ Path = [System.IO.Path]::GetFullPath('a.json'); MaxAgeHours = 24 }
                $parameters[$Parameter] = $Value
                Get-HeadStartCacheEntry @parameters
            }
        } | Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Parameter'*"
    }
}
