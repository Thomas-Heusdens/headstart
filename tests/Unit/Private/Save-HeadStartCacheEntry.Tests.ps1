# Tests for Save-HeadStartCacheEntry: saves one answer of a data source in its cache file.
# Everything is written in TestDrive; failures are made with real files in the way.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Save-HeadStartCacheEntry' {
    BeforeAll {
        $script:retrievedAt = [datetime]::new(2026, 12, 9, 10, 30, 0, [System.DateTimeKind]::Utc)
        $script:content = '{"id":"DSA-5514-1","summary":"glibc - security update","affected":[{"package":{"name":"glibc"}}]}'

        <#
        .SYNOPSIS
            Test helper: runs Save-HeadStartCacheEntry inside the module and returns all streams.
        .PARAMETER Path
            The cache file.
        .PARAMETER Content
            The answer to save.
        .EXAMPLE
            Invoke-Save -Path $file
        #>
        function script:Invoke-Save {
            param([string]$Path, [string]$Content = $script:content)

            InModuleScope HeadStart -Parameters @{ Path = $Path; Content = $Content; RetrievedAt = $script:retrievedAt } {
                param($Path, $Content, $RetrievedAt)
                Save-HeadStartCacheEntry -Path $Path -Content $Content -RetrievedAt $RetrievedAt -Verbose 2>&1 4>&1
            }
        }
    }

    BeforeEach {
        $script:folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        $script:file = Join-Path -Path $script:folder -ChildPath 'OSV' -AdditionalChildPath ('a' * 64 + '.json')
    }

    Context 'when the file can be written' {
        It 'creates the missing folders and writes the file' {
            $null = Invoke-Save -Path $script:file

            Test-Path -LiteralPath $script:file -PathType Leaf | Should -BeTrue
        }

        It 'writes JSON with exactly RetrievedAt and Content' {
            $null = Invoke-Save -Path $script:file

            $saved = Get-Content -LiteralPath $script:file -Raw | ConvertFrom-Json -AsHashtable
            @($saved.Keys | Sort-Object) -join ',' | Should -Be 'Content,RetrievedAt'
        }

        It 'keeps the content exactly as it arrived' {
            $text = "line 1`nline ""2"" with \ and unicode: $([char]0x00E9)$([char]0x4E2D)`ttab"

            $null = Invoke-Save -Path $script:file -Content $text

            (Get-Content -LiteralPath $script:file -Raw | ConvertFrom-Json).Content | Should -BeExactly $text
        }

        It 'saves an empty answer' {
            $null = Invoke-Save -Path $script:file -Content ''

            (Get-Content -LiteralPath $script:file -Raw | ConvertFrom-Json).Content | Should -BeExactly ''
        }

        It 'writes RetrievedAt as an ISO 8601 UTC time' {
            $null = Invoke-Save -Path $script:file

            $json = Get-Content -LiteralPath $script:file -Raw
            $json | Should -Match '"RetrievedAt":\s*"2026-12-09T10:30:00\.0000000Z"'
        }

        It 'writes the time in UTC when it was given in local time' {
            $local = $script:retrievedAt.ToLocalTime()

            $null = InModuleScope HeadStart -Parameters @{ Path = $script:file; RetrievedAt = $local } {
                param($Path, $RetrievedAt)
                Save-HeadStartCacheEntry -Path $Path -Content 'x' -RetrievedAt $RetrievedAt
            }

            Get-Content -LiteralPath $script:file -Raw | Should -Match '"RetrievedAt":\s*"2026-12-09T10:30:00\.0000000Z"'
        }

        It 'writes UTF-8 without a byte order mark' {
            $null = Invoke-Save -Path $script:file

            $bytes = [System.IO.File]::ReadAllBytes($script:file)
            $bytes[0] | Should -Be ([byte][char]'{')
        }

        It 'replaces an earlier answer for the same request' {
            $null = Invoke-Save -Path $script:file -Content 'old'

            $null = Invoke-Save -Path $script:file -Content 'new'

            (Get-Content -LiteralPath $script:file -Raw | ConvertFrom-Json).Content | Should -BeExactly 'new'
        }

        It 'leaves no temporary file behind' {
            $null = Invoke-Save -Path $script:file

            @(Get-ChildItem -LiteralPath (Split-Path -Path $script:file -Parent)).Name | Should -Be (Split-Path -Path $script:file -Leaf)
        }

        It 'uses the current time when RetrievedAt is left out' {
            $before = [datetime]::UtcNow.AddSeconds(-1)

            InModuleScope HeadStart -Parameters @{ Path = $script:file } {
                param($Path)
                Save-HeadStartCacheEntry -Path $Path -Content 'x'
            }

            $saved = [datetime]::Parse((Get-Content -LiteralPath $script:file -Raw | ConvertFrom-Json -DateKind String).RetrievedAt, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            $saved | Should -BeGreaterOrEqual $before
            $saved | Should -BeLessOrEqual ([datetime]::UtcNow.AddSeconds(1))
        }

        It 'returns nothing and says in a verbose message where it saved' {
            $result = Invoke-Save -Path $script:file

            @($result | Where-Object { $_ -isnot [System.Management.Automation.VerboseRecord] }) | Should -BeNullOrEmpty
            @($result | Where-Object { $_ -is [System.Management.Automation.VerboseRecord] } | ForEach-Object { $_.Message }) |
                Should -Be "Saved the answer in cache file '$($script:file)'."
        }
    }

    Context 'when the file cannot be written' {
        It 'writes error HeadStartCacheWriteFailed when a file is in the way of the folder' {
            New-Item -ItemType Directory -Path $script:folder | Out-Null
            Set-Content -LiteralPath (Join-Path -Path $script:folder -ChildPath 'OSV') -Value 'not a folder'

            $result = Invoke-Save -Path $script:file

            $errors = @($result | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
            $errors.Count | Should -Be 1
            $errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCacheWriteFailed,*'
            $errors[0].CategoryInfo.Category | Should -Be 'WriteError'
            $errors[0].TargetObject | Should -Be $script:file
            $errors[0].Exception.Message | Should -BeLike "HeadStart could not save the answer in cache file '$($script:file)':*Check that CachePath is a folder you may write to. The run goes on without saving this answer."
        }

        It 'does not stop the caller' {
            New-Item -ItemType Directory -Path $script:folder | Out-Null
            Set-Content -LiteralPath (Join-Path -Path $script:folder -ChildPath 'OSV') -Value 'not a folder'

            $after = InModuleScope HeadStart -Parameters @{ Path = $script:file } {
                param($Path)
                Save-HeadStartCacheEntry -Path $Path -Content 'x' -ErrorAction SilentlyContinue
                'still running'
            }

            $after | Should -Be 'still running'
        }

        It 'removes its temporary file when the rename fails' {
            # A folder with the name of the cache file: the file cannot replace it.
            New-Item -ItemType Directory -Path $script:file -Force | Out-Null

            $result = Invoke-Save -Path $script:file

            @($result | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }).Count | Should -Be 1
            @(Get-ChildItem -LiteralPath (Split-Path -Path $script:file -Parent)).Name | Should -Be (Split-Path -Path $script:file -Leaf)
        }

        It 'never puts the content in the error' {
            New-Item -ItemType Directory -Path $script:file -Force | Out-Null

            $result = Invoke-Save -Path $script:file -Content 'secret-looking-answer-text'

            ($result | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.Exception.Message }) |
                Should -Not -BeLike '*secret-looking-answer-text*'
        }
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an empty path'; Parameter = 'Path'; Value = '' }
        @{ Name = 'a relative path'; Parameter = 'Path'; Value = 'cache/OSV/a.json' }
        # TestDrive does not exist yet while Pester discovers the tests; validation stops before any file is used.
        @{ Name = 'a path that is not a .json file'; Parameter = 'Path'; Value = [System.IO.Path]::GetFullPath('a.txt') }
    ) {
        {
            InModuleScope HeadStart -Parameters @{ Parameter = $Parameter; Value = $Value } {
                param($Parameter, $Value)
                $parameters = @{ Path = (Join-Path -Path $TestDrive -ChildPath 'a.json'); Content = 'x' }
                $parameters[$Parameter] = $Value
                Save-HeadStartCacheEntry @parameters
            }
        } | Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Parameter'*"
    }
}
