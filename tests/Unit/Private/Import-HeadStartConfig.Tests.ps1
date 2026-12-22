# Tests for Import-HeadStartConfig: reads and checks the HeadStart settings.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Import-HeadStartConfig' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Import-HeadStartConfig inside the module.
        .DESCRIPTION
            Import-HeadStartConfig is a private function, so it can only be called inside the module.
        .PARAMETER Parameters
            The parameters for Import-HeadStartConfig, as a hashtable for splatting.
        .EXAMPLE
            Invoke-ImportConfig -Parameters @{ Override = @{ DefaultPort = 2222 } }
            Returns the default settings with DefaultPort 2222.
        #>
        function script:Invoke-ImportConfig {
            param([hashtable]$Parameters = @{})

            InModuleScope HeadStart -Parameters @{ Splat = $Parameters } {
                param($Splat)
                Import-HeadStartConfig @Splat
            }
        }

        <#
        .SYNOPSIS
            Test helper: writes a configuration file to TestDrive and returns its path.
        .DESCRIPTION
            Each test gets its own file with the given content.
        .PARAMETER Content
            The text of the file.
        .PARAMETER Name
            The file name, HeadStart.Config.psd1 by default.
        .EXAMPLE
            New-ConfigFile -Content '@{ DefaultPort = 2222 }'
            Returns the path of a file that sets DefaultPort to 2222.
        #>
        function script:New-ConfigFile {
            param([string]$Content, [string]$Name = 'HeadStart.Config.psd1')

            $filePath = Join-Path -Path $TestDrive -ChildPath $Name
            Set-Content -LiteralPath $filePath -Value $Content
            $filePath
        }

        $script:shippedPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../config/HeadStart.Config.psd1'
        $script:fieldNames = 'DefaultPort,SshConfigPath,LogPath,LogLevel,ConnectTimeoutSeconds,CommandTimeoutSeconds,MaxParallelHosts,HttpTimeoutSeconds,HttpMaxAttempts,HttpRetryDelaySeconds,HttpMaxRetryWaitSeconds,CachePath,CacheMaxAgeHours,NvdApiKeySecretName,NvdIntervalMilliseconds,NvdApiKeyIntervalMilliseconds,NvdApiUrl,NvdBatchSize,OsvApiUrl,OsvBatchSize,OsvMaxParallelRequests,KevCatalogUrl,AssumedCvss,ScoreWeightSeverity,ScoreWeightKev,ScoreWeightUsage,ReportPath,CsvDelimiter,HtmlMaxFindings'
    }

    Context 'without a configuration file' {
        It 'returns an object with PSTypeName HeadStart.Config' {
            $result = Invoke-ImportConfig

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.Config'
        }

        It 'has exactly one field per setting, in a fixed order' {
            $result = Invoke-ImportConfig

            $result.PSObject.Properties.Name -join ',' | Should -Be $script:fieldNames
        }

        It 'returns the default values' {
            $result = Invoke-ImportConfig

            $result.DefaultPort | Should -Be 22
            $result.SshConfigPath | Should -BeExactly ''
            $result.LogPath | Should -Be 'logs'
            $result.LogLevel | Should -Be 'Info'
            $result.ConnectTimeoutSeconds | Should -Be 5
            $result.CommandTimeoutSeconds | Should -Be 60
            $result.MaxParallelHosts | Should -Be 10
            $result.HttpTimeoutSeconds | Should -Be 30
            $result.HttpMaxAttempts | Should -Be 4
            $result.HttpRetryDelaySeconds | Should -Be 2
            $result.HttpMaxRetryWaitSeconds | Should -Be 120
            $result.CachePath | Should -Be 'cache'
            $result.CacheMaxAgeHours | Should -Be 24
            $result.NvdApiKeySecretName | Should -Be 'HeadStart-NvdApiKey'
            $result.NvdIntervalMilliseconds | Should -Be 6000
            $result.NvdApiKeyIntervalMilliseconds | Should -Be 600
            $result.NvdApiUrl | Should -Be 'https://services.nvd.nist.gov'
            $result.NvdBatchSize | Should -Be 100
            $result.OsvApiUrl | Should -Be 'https://api.osv.dev'
            $result.OsvBatchSize | Should -Be 1000
            $result.OsvMaxParallelRequests | Should -Be 8
            $result.KevCatalogUrl | Should -Be 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
            $result.AssumedCvss | Should -Be 7.0
            $result.AssumedCvss | Should -BeOfType [double]
            $result.ScoreWeightSeverity | Should -Be 0.5
            $result.ScoreWeightSeverity | Should -BeOfType [double]
            $result.ScoreWeightKev | Should -Be 0.3
            $result.ScoreWeightKev | Should -BeOfType [double]
            $result.ScoreWeightUsage | Should -Be 0.2
            $result.ScoreWeightUsage | Should -BeOfType [double]
            $result.ReportPath | Should -Be 'reports'
            $result.CsvDelimiter | Should -Be ','
            $result.HtmlMaxFindings | Should -Be 10000
        }
    }

    Context 'the shipped configuration file' {
        It 'lists every setting' {
            $shipped = Import-PowerShellDataFile -LiteralPath $script:shippedPath

            ($shipped.Keys | Sort-Object) -join ',' | Should -Be ((($script:fieldNames -split ',') | Sort-Object) -join ',')
        }

        It 'holds the same values as the defaults' {
            $fromFile = Invoke-ImportConfig -Parameters @{ Path = $script:shippedPath }
            $defaults = Invoke-ImportConfig

            foreach ($name in $script:fieldNames -split ',') {
                $fromFile.$name | Should -Be $defaults.$name -Because "setting $name must match its default"
            }
        }
    }

    Context 'with a configuration file' {
        It 'uses a value from the file instead of the default' {
            $path = New-ConfigFile -Content "@{ DefaultPort = 2222 }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.DefaultPort | Should -Be 2222
        }

        It 'keeps the default for a setting the file leaves out' {
            $path = New-ConfigFile -Content "@{ DefaultPort = 2222 }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.LogPath | Should -Be 'logs'
            $result.LogLevel | Should -Be 'Info'
        }

        It 'accepts an empty file and returns the defaults' {
            $path = New-ConfigFile -Content '@{}'

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.DefaultPort | Should -Be 22
        }

        It 'ignores the case of setting names and keeps the field names' {
            $path = New-ConfigFile -Content "@{ defaultport = 2222 }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.PSObject.Properties.Name -join ',' | Should -BeExactly $script:fieldNames
            $result.DefaultPort | Should -Be 2222
        }
    }

    Context 'with overrides' {
        It 'uses an override instead of the value in the file' {
            $path = New-ConfigFile -Content "@{ DefaultPort = 2222 }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path; Override = @{ DefaultPort = 2200 } }

            $result.DefaultPort | Should -Be 2200
        }

        It 'uses an override instead of the default without a file' {
            $result = Invoke-ImportConfig -Parameters @{ Override = @{ LogLevel = 'Verbose' } }

            $result.LogLevel | Should -Be 'Verbose'
        }

        It 'rejects an unknown override' {
            { Invoke-ImportConfig -Parameters @{ Override = @{ MaxParalel = 5 } } } |
                Should -Throw -ExpectedMessage "*'MaxParalel' in the overrides is not a known setting*"
        }

        It 'rejects an override with the wrong type' {
            { Invoke-ImportConfig -Parameters @{ Override = @{ DefaultPort = 'twenty-two' } } } |
                Should -Throw -ExpectedMessage "*'DefaultPort' in the overrides must be a whole number from 1 to 65535*"
        }
    }

    Context 'with an unreadable configuration file' {
        It 'throws when the file does not exist' {
            $path = Join-Path -Path $TestDrive -ChildPath 'Missing.psd1'

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'$path' does not exist*"
        }

        It 'throws when the file is not valid PowerShell data' {
            $path = New-ConfigFile -Content '@{ DefaultPort = '

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'$path' could not be read*"
        }

        It 'throws when the file runs a command' {
            $path = New-ConfigFile -Content '@{ LogPath = (Get-Location).Path }'

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'$path' could not be read*"
        }

        It 'throws when the file holds no hashtable' {
            $path = New-ConfigFile -Content "'DefaultPort = 22'"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'$path' could not be read*"
        }
    }

    Context 'with invalid settings' {
        It 'rejects an unknown setting and lists the known ones' {
            $path = New-ConfigFile -Content "@{ MaxParalel = 5 }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'MaxParalel' in the configuration file*is not a known setting. Known settings: DefaultPort, SshConfigPath, LogPath, LogLevel, ConnectTimeoutSeconds, CommandTimeoutSeconds, MaxParallelHosts, HttpTimeoutSeconds, HttpMaxAttempts, HttpRetryDelaySeconds, HttpMaxRetryWaitSeconds, CachePath, CacheMaxAgeHours, NvdApiKeySecretName, NvdIntervalMilliseconds, NvdApiKeyIntervalMilliseconds, NvdApiUrl, NvdBatchSize, OsvApiUrl, OsvBatchSize, OsvMaxParallelRequests, KevCatalogUrl, AssumedCvss, ScoreWeightSeverity, ScoreWeightKev, ScoreWeightUsage, ReportPath, CsvDelimiter, HtmlMaxFindings.*"
        }

        It 'never repeats the value of an unknown setting, so a secret is not shown' {
            $path = New-ConfigFile -Content "@{ ApiKey = 'not-a-real-key-123' }"

            $message = try {
                Invoke-ImportConfig -Parameters @{ Path = $path }
                'no error'
            } catch {
                $_.Exception.Message
            }

            $message | Should -BeLike "*'ApiKey'*"
            $message | Should -Not -BeLike '*not-a-real-key-123*'
        }

        It 'rejects a port written as text' {
            $path = New-ConfigFile -Content "@{ DefaultPort = '22' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'DefaultPort'*must be a whole number from 1 to 65535*"
        }

        It 'rejects port <Port>, outside 1 to 65535' -ForEach @(
            @{ Port = 0 }
            @{ Port = 65536 }
        ) {
            $path = New-ConfigFile -Content "@{ DefaultPort = $Port }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'DefaultPort'*must be a whole number from 1 to 65535*"
        }

        It 'uses a connection timeout from the file' {
            $path = New-ConfigFile -Content '@{ ConnectTimeoutSeconds = 10 }'

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.ConnectTimeoutSeconds | Should -Be 10
        }

        It 'rejects connection timeout <Seconds>, outside 1 to 60' -ForEach @(
            @{ Seconds = 0 }
            @{ Seconds = 61 }
        ) {
            $path = New-ConfigFile -Content "@{ ConnectTimeoutSeconds = $Seconds }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'ConnectTimeoutSeconds'*must be a whole number from 1 to 60*"
        }

        It 'rejects a connection timeout written as text' {
            $path = New-ConfigFile -Content "@{ ConnectTimeoutSeconds = '5' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'ConnectTimeoutSeconds'*must be a whole number from 1 to 60*"
        }

        It 'uses a command timeout from the file' {
            $path = New-ConfigFile -Content '@{ CommandTimeoutSeconds = 120 }'

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.CommandTimeoutSeconds | Should -Be 120
        }

        It 'rejects command timeout <Seconds>, outside 5 to 600' -ForEach @(
            @{ Seconds = 4 }
            @{ Seconds = 601 }
        ) {
            $path = New-ConfigFile -Content "@{ CommandTimeoutSeconds = $Seconds }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'CommandTimeoutSeconds'*must be a whole number from 5 to 600*"
        }

        It 'rejects a command timeout shorter than the connection timeout' {
            $path = New-ConfigFile -Content '@{ ConnectTimeoutSeconds = 30; CommandTimeoutSeconds = 20 }'

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'CommandTimeoutSeconds' (20) must be at least 'ConnectTimeoutSeconds' (30)*"
        }

        It 'checks the two timeouts after the overrides are applied' {
            $path = New-ConfigFile -Content '@{ ConnectTimeoutSeconds = 30; CommandTimeoutSeconds = 20 }'

            $result = Invoke-ImportConfig -Parameters @{ Path = $path; Override = @{ CommandTimeoutSeconds = 30 } }

            $result.CommandTimeoutSeconds | Should -Be 30
        }

        It 'accepts a command timeout equal to the connection timeout' {
            $result = Invoke-ImportConfig -Parameters @{ Override = @{ ConnectTimeoutSeconds = 10; CommandTimeoutSeconds = 10 } }

            $result.CommandTimeoutSeconds | Should -Be 10
        }

        It 'uses <Hosts> parallel host(s) from the file' -ForEach @(
            @{ Hosts = 1 }
            @{ Hosts = 64 }
        ) {
            $path = New-ConfigFile -Content "@{ MaxParallelHosts = $Hosts }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.MaxParallelHosts | Should -Be $Hosts
        }

        It 'rejects <Hosts> parallel hosts, outside 1 to 64' -ForEach @(
            @{ Hosts = 0 }
            @{ Hosts = 65 }
        ) {
            $path = New-ConfigFile -Content "@{ MaxParallelHosts = $Hosts }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'MaxParallelHosts'*must be a whole number from 1 to 64*"
        }

        It 'uses <Name> <Value> from the file, at the edge of <Minimum> to <Maximum>' -ForEach @(
            @{ Name = 'HttpTimeoutSeconds'; Value = 1; Minimum = 1; Maximum = 300 }
            @{ Name = 'HttpTimeoutSeconds'; Value = 300; Minimum = 1; Maximum = 300 }
            @{ Name = 'HttpMaxAttempts'; Value = 1; Minimum = 1; Maximum = 10 }
            @{ Name = 'HttpMaxAttempts'; Value = 10; Minimum = 1; Maximum = 10 }
            @{ Name = 'HttpRetryDelaySeconds'; Value = 1; Minimum = 1; Maximum = 60 }
            @{ Name = 'HttpRetryDelaySeconds'; Value = 60; Minimum = 1; Maximum = 60 }
            @{ Name = 'HttpMaxRetryWaitSeconds'; Value = 1; Minimum = 1; Maximum = 3600 }
            @{ Name = 'HttpMaxRetryWaitSeconds'; Value = 3600; Minimum = 1; Maximum = 3600 }
            @{ Name = 'CacheMaxAgeHours'; Value = 1; Minimum = 1; Maximum = 720 }
            @{ Name = 'CacheMaxAgeHours'; Value = 720; Minimum = 1; Maximum = 720 }
            @{ Name = 'NvdIntervalMilliseconds'; Value = 100; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdIntervalMilliseconds'; Value = 60000; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdApiKeyIntervalMilliseconds'; Value = 100; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdApiKeyIntervalMilliseconds'; Value = 60000; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdBatchSize'; Value = 1; Minimum = 1; Maximum = 100 }
            @{ Name = 'NvdBatchSize'; Value = 100; Minimum = 1; Maximum = 100 }
            @{ Name = 'OsvBatchSize'; Value = 1; Minimum = 1; Maximum = 1000 }
            @{ Name = 'OsvBatchSize'; Value = 1000; Minimum = 1; Maximum = 1000 }
            @{ Name = 'OsvMaxParallelRequests'; Value = 1; Minimum = 1; Maximum = 32 }
            @{ Name = 'OsvMaxParallelRequests'; Value = 32; Minimum = 1; Maximum = 32 }
            @{ Name = 'HtmlMaxFindings'; Value = 1; Minimum = 1; Maximum = 100000 }
            @{ Name = 'HtmlMaxFindings'; Value = 100000; Minimum = 1; Maximum = 100000 }
        ) {
            $path = New-ConfigFile -Content "@{ $Name = $Value }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.$Name | Should -Be $Value
        }

        It 'rejects <Name> <Value>, outside <Minimum> to <Maximum>' -ForEach @(
            @{ Name = 'HttpTimeoutSeconds'; Value = 0; Minimum = 1; Maximum = 300 }
            @{ Name = 'HttpTimeoutSeconds'; Value = 301; Minimum = 1; Maximum = 300 }
            @{ Name = 'HttpMaxAttempts'; Value = 0; Minimum = 1; Maximum = 10 }
            @{ Name = 'HttpMaxAttempts'; Value = 11; Minimum = 1; Maximum = 10 }
            @{ Name = 'HttpRetryDelaySeconds'; Value = 0; Minimum = 1; Maximum = 60 }
            @{ Name = 'HttpRetryDelaySeconds'; Value = 61; Minimum = 1; Maximum = 60 }
            @{ Name = 'HttpMaxRetryWaitSeconds'; Value = 0; Minimum = 1; Maximum = 3600 }
            @{ Name = 'HttpMaxRetryWaitSeconds'; Value = 3601; Minimum = 1; Maximum = 3600 }
            @{ Name = 'CacheMaxAgeHours'; Value = 0; Minimum = 1; Maximum = 720 }
            @{ Name = 'CacheMaxAgeHours'; Value = 721; Minimum = 1; Maximum = 720 }
            @{ Name = 'NvdIntervalMilliseconds'; Value = 99; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdIntervalMilliseconds'; Value = 60001; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdApiKeyIntervalMilliseconds'; Value = 99; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdApiKeyIntervalMilliseconds'; Value = 60001; Minimum = 100; Maximum = 60000 }
            @{ Name = 'NvdBatchSize'; Value = 0; Minimum = 1; Maximum = 100 }
            @{ Name = 'NvdBatchSize'; Value = 101; Minimum = 1; Maximum = 100 }
            @{ Name = 'OsvBatchSize'; Value = 0; Minimum = 1; Maximum = 1000 }
            @{ Name = 'OsvBatchSize'; Value = 1001; Minimum = 1; Maximum = 1000 }
            @{ Name = 'OsvMaxParallelRequests'; Value = 0; Minimum = 1; Maximum = 32 }
            @{ Name = 'OsvMaxParallelRequests'; Value = 33; Minimum = 1; Maximum = 32 }
            @{ Name = 'HtmlMaxFindings'; Value = 0; Minimum = 1; Maximum = 100000 }
            @{ Name = 'HtmlMaxFindings'; Value = 100001; Minimum = 1; Maximum = 100000 }
        ) {
            $path = New-ConfigFile -Content "@{ $Name = $Value }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'$Name'*must be a whole number from $Minimum to $Maximum*"
        }

        It 'rejects a log level that does not exist' {
            $path = New-ConfigFile -Content "@{ LogLevel = 'Debug' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'LogLevel'*must be one of: Error, Warning, Info, Verbose*"
        }

        It 'rejects an empty log path' {
            $path = New-ConfigFile -Content "@{ LogPath = ' ' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'LogPath'*must be text that is not empty*"
        }

        It 'rejects an empty report path' {
            $path = New-ConfigFile -Content "@{ ReportPath = ' ' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'ReportPath'*must be text that is not empty*"
        }

        It 'uses a semicolon as CSV delimiter from the file' {
            $path = New-ConfigFile -Content "@{ CsvDelimiter = ';' }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.CsvDelimiter | Should -BeExactly ';'
        }

        It 'rejects the CSV delimiter <Name>' -ForEach @(
            @{ Name = 'tab'; Text = '"`t"' }
            @{ Name = 'two commas'; Text = "',,'" }
            @{ Name = 'a double quote'; Text = "'`"'" }
            @{ Name = 'an empty text'; Text = "''" }
            @{ Name = 'a number'; Text = '1' }
        ) {
            $path = New-ConfigFile -Content "@{ CsvDelimiter = $Text }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'CsvDelimiter'*must be a comma (,) or a semicolon (;)*"
        }

        It 'rejects an empty NVD API key secret name' {
            $path = New-ConfigFile -Content "@{ NvdApiKeySecretName = '' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'NvdApiKeySecretName'*must be text that is not empty*"
        }

        It 'uses an https address with a path for the OSV API from the file' {
            $path = New-ConfigFile -Content "@{ OsvApiUrl = 'https://osv.example.test/mirror' }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.OsvApiUrl | Should -BeExactly 'https://osv.example.test/mirror'
        }

        It 'rejects the OSV API address <Value>, which is not an absolute https address' -ForEach @(
            @{ Value = 'http://api.osv.dev' }
            @{ Value = 'api.osv.dev' }
            @{ Value = '/v1/querybatch' }
            @{ Value = 'ftp://api.osv.dev' }
            @{ Value = 'https://' }
        ) {
            $path = New-ConfigFile -Content "@{ OsvApiUrl = '$Value' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'OsvApiUrl'*must be an absolute https address*"
        }

        It 'uses AssumedCvss <Text> from the file, as a double' -ForEach @(
            @{ Text = '0'; Expected = 0.0 }
            @{ Text = '10'; Expected = 10.0 }
            @{ Text = '10.0'; Expected = 10.0 }
            @{ Text = '6.5'; Expected = 6.5 }
            @{ Text = '8'; Expected = 8.0 }
        ) {
            $path = New-ConfigFile -Content "@{ AssumedCvss = $Text }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.AssumedCvss | Should -Be $Expected
            $result.AssumedCvss | Should -BeOfType [double]
        }

        It 'rejects AssumedCvss <Text> in the file' -ForEach @(
            @{ Text = '-0.1' }
            @{ Text = '10.1' }
            @{ Text = '11' }
            @{ Text = "'7.0'" }
            @{ Text = '$true' }
            @{ Text = '$null' }
            @{ Text = '7.0d' }
        ) {
            $path = New-ConfigFile -Content "@{ AssumedCvss = $Text }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'AssumedCvss'*must be a number from 0 to 10*"
        }

        It 'rejects an AssumedCvss override of <Name>' -ForEach @(
            @{ Name = 'NaN'; Value = [double]::NaN }
            @{ Name = 'infinity'; Value = [double]::PositiveInfinity }
        ) {
            { Invoke-ImportConfig -Parameters @{ Override = @{ AssumedCvss = $Value } } } |
                Should -Throw -ExpectedMessage "*'AssumedCvss' in the overrides must be a number from 0 to 10*"
        }

        It 'uses <Name> <Text> from the file, as a double' -ForEach @(
            @{ Name = 'ScoreWeightSeverity'; Text = '0'; Expected = 0.0 }
            @{ Name = 'ScoreWeightSeverity'; Text = '100'; Expected = 100.0 }
            @{ Name = 'ScoreWeightKev'; Text = '0'; Expected = 0.0 }
            @{ Name = 'ScoreWeightKev'; Text = '100.0'; Expected = 100.0 }
            @{ Name = 'ScoreWeightUsage'; Text = '0.0'; Expected = 0.0 }
            @{ Name = 'ScoreWeightUsage'; Text = '0.25'; Expected = 0.25 }
        ) {
            $path = New-ConfigFile -Content "@{ $Name = $Text }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.$Name | Should -Be $Expected
            $result.$Name | Should -BeOfType [double]
        }

        It 'rejects <Name> <Text> in the file' -ForEach @(
            @{ Name = 'ScoreWeightSeverity'; Text = '-0.1' }
            @{ Name = 'ScoreWeightSeverity'; Text = '100.1' }
            @{ Name = 'ScoreWeightKev'; Text = '-1' }
            @{ Name = 'ScoreWeightKev'; Text = "'0.3'" }
            @{ Name = 'ScoreWeightUsage'; Text = '101' }
            @{ Name = 'ScoreWeightUsage'; Text = '$null' }
        ) {
            $path = New-ConfigFile -Content "@{ $Name = $Text }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'$Name'*must be a number from 0 to 100*"
        }

        It 'accepts one weight above 0 with the other two 0' {
            $result = Invoke-ImportConfig -Parameters @{ Override = @{ ScoreWeightSeverity = 0; ScoreWeightKev = 1; ScoreWeightUsage = 0 } }

            $result.ScoreWeightKev | Should -Be 1.0
        }

        It 'rejects three weights that are all <Name>' -ForEach @(
            @{ Name = '0'; Value = 0 }
            @{ Name = 'too small to calculate with'; Value = 1e-40 }
        ) {
            { Invoke-ImportConfig -Parameters @{ Override = @{ ScoreWeightSeverity = $Value; ScoreWeightKev = $Value; ScoreWeightUsage = $Value } } } |
                Should -Throw -ExpectedMessage "*At least one of 'ScoreWeightSeverity', 'ScoreWeightKev' and 'ScoreWeightUsage' must be more than 0*"
        }

        It 'checks the weights after the overrides are applied' {
            $path = New-ConfigFile -Content '@{ ScoreWeightSeverity = 0; ScoreWeightKev = 0; ScoreWeightUsage = 0 }'

            $result = Invoke-ImportConfig -Parameters @{ Path = $path; Override = @{ ScoreWeightUsage = 0.2 } }

            $result.ScoreWeightUsage | Should -Be 0.2
        }

        It 'reports wrong timeouts and wrong weights in one message' {
            $message = try {
                Invoke-ImportConfig -Parameters @{ Override = @{ ConnectTimeoutSeconds = 30; CommandTimeoutSeconds = 20; ScoreWeightSeverity = 0; ScoreWeightKev = 0; ScoreWeightUsage = 0 } }
                'no error'
            } catch {
                $_.Exception.Message
            }

            $message | Should -BeLike "*'CommandTimeoutSeconds' (20) must be at least*"
            $message | Should -BeLike '*At least one of*must be more than 0*'
        }

        It 'uses an https address for the KEV catalog from the file' {
            $path = New-ConfigFile -Content "@{ KevCatalogUrl = 'https://kev.example.test/feeds/known_exploited_vulnerabilities.json' }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.KevCatalogUrl | Should -BeExactly 'https://kev.example.test/feeds/known_exploited_vulnerabilities.json'
        }

        It 'rejects the KEV catalog address <Value>' -ForEach @(
            @{ Value = 'http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' }
            @{ Value = 'known_exploited_vulnerabilities.json' }
            @{ Value = 'https://kev.example.test/feeds/known_exploited_vulnerabilities.json#top' }
        ) {
            $path = New-ConfigFile -Content "@{ KevCatalogUrl = '$Value' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'KevCatalogUrl'*must be an absolute https address*"
        }

        It 'uses an https address for the NVD API from the file' {
            $path = New-ConfigFile -Content "@{ NvdApiUrl = 'https://nvd.example.test/mirror' }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path }

            $result.NvdApiUrl | Should -BeExactly 'https://nvd.example.test/mirror'
        }

        It 'rejects the NVD API address <Value>' -ForEach @(
            @{ Value = 'http://services.nvd.nist.gov' }
            @{ Value = 'services.nvd.nist.gov' }
            @{ Value = 'https://services.nvd.nist.gov/?cveIds=CVE-2023-4911' }
        ) {
            $path = New-ConfigFile -Content "@{ NvdApiUrl = '$Value' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'NvdApiUrl'*must be an absolute https address*"
        }

        It 'rejects an OSV API address with a query or a fragment' -ForEach @(
            @{ Value = 'https://api.osv.dev/?key=1' }
            @{ Value = 'https://api.osv.dev/#top' }
        ) {
            $path = New-ConfigFile -Content "@{ OsvApiUrl = '$Value' }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'OsvApiUrl'*must be an absolute https address*"
        }

        It 'rejects a setting that is $null' {
            $path = New-ConfigFile -Content '@{ LogPath = $null }'

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'LogPath'*must be text that is not empty*"
        }

        It 'reports every invalid setting in one message' {
            $path = New-ConfigFile -Content "@{ DefaultPort = 0; LogLevel = 'Debug' }"

            $message = try {
                Invoke-ImportConfig -Parameters @{ Path = $path }
                'no error'
            } catch {
                $_.Exception.Message
            }

            $message | Should -BeLike "*'DefaultPort'*"
            $message | Should -BeLike "*'LogLevel'*"
        }
    }

    Context 'the ssh configuration file (SshConfigPath)' {
        BeforeAll {
            $script:sshConfigFile = Join-Path -Path $TestDrive -ChildPath 'ssh config'
            Set-Content -LiteralPath $script:sshConfigFile -Value 'IdentitiesOnly yes'
        }

        It 'returns the full path of an existing file' {
            $result = Invoke-ImportConfig -Parameters @{ Override = @{ SshConfigPath = $script:sshConfigFile } }

            $result.SshConfigPath | Should -BeExactly $script:sshConfigFile
        }

        It 'turns a relative path into a full path, read from the current location' {
            Push-Location -LiteralPath $TestDrive
            try {
                $result = Invoke-ImportConfig -Parameters @{ Override = @{ SshConfigPath = './ssh config' } }
            } finally {
                Pop-Location
            }

            $result.SshConfigPath | Should -BeExactly $script:sshConfigFile
        }

        It 'accepts an empty text, so an override can go back to the ssh configuration of the user' {
            $path = New-ConfigFile -Content "@{ SshConfigPath = '$($script:sshConfigFile)' }"

            $result = Invoke-ImportConfig -Parameters @{ Path = $path; Override = @{ SshConfigPath = '' } }

            $result.SshConfigPath | Should -BeExactly ''
        }

        It 'rejects <Name>' -ForEach @(
            @{ Name = 'a file that does not exist'; Text = "'no-such-file'" }
            @{ Name = 'a folder'; Text = "'.'" }
            @{ Name = 'only spaces'; Text = "'  '" }
            @{ Name = 'a number'; Text = '1' }
            @{ Name = '$null'; Text = '$null' }
        ) {
            $path = New-ConfigFile -Content "@{ SshConfigPath = $Text }"

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ExpectedMessage "*'SshConfigPath'*must be the path of an existing file, or empty to use your own ssh configuration*"
        }
    }

    Context 'with invalid parameters' {
        It 'rejects an empty path' {
            { Invoke-ImportConfig -Parameters @{ Path = '' } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a path that is not a .psd1 file' {
            $path = New-ConfigFile -Content '@{}' -Name 'hosts.csv'

            { Invoke-ImportConfig -Parameters @{ Path = $path } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects $null overrides' {
            { Invoke-ImportConfig -Parameters @{ Override = $null } } |
                Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
