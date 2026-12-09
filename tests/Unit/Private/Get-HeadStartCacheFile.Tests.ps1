# Tests for Get-HeadStartCacheFile: the path of the cache file for one request to a data source.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Get-HeadStartCacheFile' {
    BeforeAll {
        $script:cachePath = Join-Path -Path $TestDrive -ChildPath 'cache'

        <#
        .SYNOPSIS
            Test helper: runs Get-HeadStartCacheFile inside the module.
        .DESCRIPTION
            Defaults: GET of https://api.example.test/v1/vulns/DSA-5514-1 for source OSV in the
            cache folder in TestDrive.
        .PARAMETER Parameters
            Parameters that replace or add to the defaults.
        .EXAMPLE
            Invoke-CacheFile -Parameters @{ Source = 'NVD' }
        #>
        function script:Invoke-CacheFile {
            param([hashtable]$Parameters = @{})

            $all = @{ CachePath = $script:cachePath; Source = 'OSV'; Method = 'Get'; Uri = 'https://api.example.test/v1/vulns/DSA-5514-1' }
            foreach ($key in $Parameters.Keys) {
                $all[$key] = $Parameters[$key]
            }

            InModuleScope HeadStart -Parameters @{ All = $all } {
                param($All)
                Get-HeadStartCacheFile @All
            }
        }

        <#
        .SYNOPSIS
            Test helper: the SHA-256 of a text in UTF-8, as lowercase hex, computed with Get-FileHash.
        .DESCRIPTION
            A second way to compute the hash, independent of the code under test.
        .PARAMETER Text
            The text to hash.
        .EXAMPLE
            Get-TextHash "GET`nhttps://api.example.test/`n"
        #>
        function script:Get-TextHash {
            param([string]$Text)
            $stream = [System.IO.MemoryStream]::new([System.Text.Encoding]::UTF8.GetBytes($Text))
            (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }

    It 'returns the cache folder, the source and the SHA-256 of method, address and body as the path' {
        $expectedName = (Get-TextHash "GET`nhttps://api.example.test/v1/vulns/DSA-5514-1`n") + '.json'

        $path = Invoke-CacheFile

        $path | Should -BeOfType [string]
        $path | Should -Be (Join-Path -Path $script:cachePath -ChildPath 'OSV' -AdditionalChildPath $expectedName)
    }

    It 'hashes the body of a POST request too' {
        $body = '{"package":{"name":"openssl","ecosystem":"Debian:12"},"version":"3.0.15-1~deb12u1"}'
        $expectedName = (Get-TextHash "POST`nhttps://api.example.test/v1/query`n$body") + '.json'

        $path = Invoke-CacheFile -Parameters @{ Method = 'Post'; Uri = 'https://api.example.test/v1/query'; Body = $body }

        Split-Path -Path $path -Leaf | Should -Be $expectedName
    }

    It 'gives the same path for the same request' {
        Invoke-CacheFile | Should -Be (Invoke-CacheFile)
    }

    It 'gives another path when <Name> differs' -ForEach @(
        @{ Name = 'the method'; Change = @{ Method = 'Post' } }
        @{ Name = 'the address'; Change = @{ Uri = 'https://api.example.test/v1/vulns/DSA-5514-2' } }
        @{ Name = 'the query'; Change = @{ Uri = 'https://api.example.test/v1/vulns/DSA-5514-1?page=2' } }
        @{ Name = 'the body'; Change = @{ Method = 'Post'; Body = '{"a":1}' } }
        @{ Name = 'the source'; Change = @{ Source = 'NVD' } }
    ) {
        Invoke-CacheFile -Parameters $Change | Should -Not -Be (Invoke-CacheFile)
    }

    It 'ignores the case of the method and of the host name' {
        Invoke-CacheFile -Parameters @{ Method = 'GET'; Uri = 'https://API.Example.TEST/v1/vulns/DSA-5514-1' } |
            Should -Be (Invoke-CacheFile)
    }

    It 'never puts request data in the file name' {
        $path = Invoke-CacheFile -Parameters @{ Method = 'Post'; Uri = 'https://api.example.test/v1/query'; Body = '{"package":{"name":"openssl"}}' }

        Split-Path -Path $path -Leaf | Should -Match '\A[0-9a-f]{64}\.json\z'
    }

    It 'reads a relative cache folder from the current location' {
        Push-Location -Path $TestDrive
        try {
            $path = Invoke-CacheFile -Parameters @{ CachePath = 'cache' }
        } finally {
            Pop-Location
        }

        $path | Should -BeLike (Join-Path -Path $TestDrive -ChildPath 'cache' -AdditionalChildPath 'OSV', '*.json')
    }

    It 'creates no folder or file' {
        $null = Invoke-CacheFile

        Test-Path -LiteralPath $script:cachePath | Should -BeFalse
    }

    It 'refuses the source name <Source>' -ForEach @(
        @{ Source = '' }
        @{ Source = '../OSV' }
        @{ Source = 'O S V' }
        @{ Source = 'OSV\..' }
        @{ Source = ('A' * 33) }
    ) {
        { Invoke-CacheFile -Parameters @{ Source = $Source } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter 'Source'*"
    }

    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an empty cache folder'; Parameter = 'CachePath'; Value = '' }
        @{ Name = 'a relative address'; Parameter = 'Uri'; Value = '/v1/vulns/DSA-5514-1' }
        @{ Name = 'the method Put'; Parameter = 'Method'; Value = 'Put' }
    ) {
        { Invoke-CacheFile -Parameters @{ $Parameter = $Value } } |
            Should -Throw -ErrorId 'ParameterArgumentValidationError*' -ExpectedMessage "*parameter '$Parameter'*"
    }
}
