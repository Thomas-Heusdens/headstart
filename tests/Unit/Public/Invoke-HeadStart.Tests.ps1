# Tests for Invoke-HeadStart: one complete run, from the host list to the reports. The steps that
# use the network (host check, collection, OSV, NVD and KEV) are mocked. Everything else is real:
# the settings, the host list, the log, the ranking, the action list and the reports.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Invoke-HeadStart' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: writes a host list in TestDrive and returns its path.
        .PARAMETER Line
            The lines of the file.
        .EXAMPLE
            New-HostList -Line 'Address,User', 'host01.example.test,scanuser'
            Returns the path of a list with one host.
        #>
        function script:New-HostList {
            param([string[]]$Line = @('Address,User,Port', 'host01.example.test,scanuser,', 'host02.example.test,scanuser,2222', 'host03.example.test,scanuser,'))

            $path = Join-Path -Path $TestDrive -ChildPath "$([guid]::NewGuid().ToString('N')).csv"
            Set-Content -LiteralPath $path -Value $Line
            $path
        }

        <#
        .SYNOPSIS
            Test helper: runs Invoke-HeadStart and sorts what comes out by stream.
        .DESCRIPTION
            Every run has its own folder in TestDrive for the log, the reports and the cache.
        .PARAMETER Parameter
            Parameters for Invoke-HeadStart, on top of the host list and the settings.
        .PARAMETER Setting
            Settings, on top of the folders.
        .EXAMPLE
            (Invoke-Run -Parameter @{ PassThru = $true }).Output
            Returns the run result.
        #>
        function script:Invoke-Run {
            param([hashtable]$Parameter = @{}, [hashtable]$Setting = @{})

            $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
            $settings = @{ LogPath = "$folder/logs"; ReportPath = "$folder/reports"; CachePath = "$folder/cache" }
            foreach ($name in $Setting.Keys) {
                $settings[$name] = $Setting[$name]
            }
            $arguments = @{ Setting = $settings }
            if (-not $Parameter.ContainsKey('HostListPath')) {
                $arguments['HostListPath'] = New-HostList
            }
            $script:lastFolder = $folder

            $records = @(Invoke-HeadStart @arguments @Parameter 2>&1 3>&1 6>&1)
            @{
                Output   = @($records | Where-Object { $_.GetType().Name -eq 'PSCustomObject' })
                Errors   = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
                Warnings = @($records | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                Screen   = @($records | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { "$_" })
                Folder   = $folder
                Reports  = @(Get-ChildItem -Path "$folder/reports" -File -ErrorAction Ignore)
                Log      = @(Get-ChildItem -Path "$folder/logs" -File -ErrorAction Ignore | Get-Content)
            }
        }

        <#
        .SYNOPSIS
            Test helper: the log of the last run, also when the run was stopped by an error.
        .EXAMPLE
            Get-LastLog
            Returns the lines of the log file.
        #>
        function script:Get-LastLog {
            @(Get-ChildItem -Path "$script:lastFolder/logs" -File -ErrorAction Ignore | Get-Content)
        }
    }

    BeforeEach {
        # host02 cannot be reached, the others are ready.
        Mock Test-HeadStartHost -ModuleName HeadStart {
            InModuleScope HeadStart -Parameters @{ Target = $InputObject } {
                param($Target)
                $fields = @{ Address = $Target.Address; Port = $Target.Port; User = $Target.User }
                if ($Target.Address -like 'host02*') {
                    New-HeadStartHost @fields -Status 'PortUnreachable' -Reason 'Port 2222 did not answer.'
                } else {
                    New-HeadStartHost @fields -Status 'Ready' -Os 'debian' -OsVersion '12' -Ecosystem 'Debian:12'
                }
            }
        }

        # Every ready host has one package.
        Mock Invoke-HeadStartCollection -ModuleName HeadStart {
            InModuleScope HeadStart -Parameters @{ Targets = $InputObject } {
                param($Targets)
                $packages = foreach ($target in $Targets | Where-Object { $_.Status -eq 'Ready' }) {
                    New-HeadStartPackage -TargetHost $target -Name 'libssl3' -Version '3.0.9-1' -SourceName 'openssl' -SourceVersion '3.0.9-1'
                }
                @{ Hosts = @($Targets); Packages = @($packages) }
            }
        }

        # Every package has one vulnerability.
        Mock Invoke-HeadStartOsvMatching -ModuleName HeadStart {
            InModuleScope HeadStart -Parameters @{ Packages = $Package } {
                param($Packages)
                $findings = foreach ($package in $Packages) {
                    New-HeadStartFinding -Package $package -Status 'Vulnerable' -Cve 'CVE-2023-5363' -OsvIds 'DSA-5532-1' -FixedVersion '3.0.11-1'
                }
                $source = if ($Packages.Count -gt 0) { New-HeadStartSource -Name 'OSV' -Status 'Fresh' -RetrievedAt ([DateTimeOffset]::Now) }
                @{ Findings = @($findings); Source = $source }
            }
        }

        # The finding of host03 has the highest score, so the ranking has something to turn around.
        Mock Invoke-HeadStartEnrichment -ModuleName HeadStart {
            InModuleScope HeadStart -Parameters @{ Findings = $Finding } {
                param($Findings)
                $scored = foreach ($item in $Findings) {
                    $score = if ($item.Package.Host.Address -like 'host03*') { 60.0 } else { 40.0 }
                    New-HeadStartFinding -Package $item.Package -Status 'Vulnerable' -Cve $item.Cve -OsvIds $item.OsvIds -FixedVersion $item.FixedVersion `
                        -Cvss 7.5 -CvssVersion '3.1' -OnKev 'No' -Score $score -Explanation "Score $score."
                }
                $sources = if ($Findings.Count -gt 0) {
                    New-HeadStartSource -Name 'NVD' -Status 'Fresh' -RetrievedAt ([DateTimeOffset]::Now)
                    New-HeadStartSource -Name 'KEV' -Status 'Unavailable' -Reason 'HTTP 503 after 4 attempts.'
                }
                @{ Findings = @($scored); Sources = @($sources) }
            }
        }

        $script:progress = [System.Collections.Generic.List[string]]::new()
        Mock Write-Progress -ModuleName HeadStart {
            $state = if ($PesterBoundParameters.ContainsKey('Completed')) { 'closed' } else { "$Status, $PercentComplete%" }
            $script:progress.Add("$Activity | $state")
        }
    }

    Context 'the run result' {
        It 'returns nothing without -PassThru' {
            (Invoke-Run).Output | Should -HaveCount 0
        }

        It 'returns one HeadStart.RunResult with -PassThru, with everything the run found' {
            $output = (Invoke-Run -Parameter @{ PassThru = $true }).Output

            $output | Should -HaveCount 1
            $output[0].PSObject.TypeNames | Should -Contain 'HeadStart.RunResult'
            $output[0].HostsTotal | Should -Be 3
            $output[0].HostsScanned | Should -Be 2
            $output[0].Hosts.Address | Should -Be @('host01.example.test', 'host02.example.test', 'host03.example.test')
            $output[0].Packages.Count | Should -Be 2
            $output[0].Actions.Count | Should -Be 1
            $output[0].Sources.Name | Should -Be @('OSV', 'NVD', 'KEV')
            $output[0].End | Should -BeGreaterOrEqual $output[0].Start
        }

        It 'puts the finding with the highest score first' {
            $output = (Invoke-Run -Parameter @{ PassThru = $true }).Output

            $output[0].Findings.Score | Should -Be @(60.0, 40.0)
        }
    }

    Context 'the settings' {
        It 'passes the settings to the steps' {
            $null = Invoke-Run -Setting @{
                ConnectTimeoutSeconds = 3; CommandTimeoutSeconds = 33; MaxParallelHosts = 4; OsvApiUrl = 'https://osv.example.test'
                OsvBatchSize = 50; OsvMaxParallelRequests = 2; CacheMaxAgeHours = 12; HttpTimeoutSeconds = 11; HttpMaxAttempts = 3
                HttpRetryDelaySeconds = 5; HttpMaxRetryWaitSeconds = 60; AssumedCvss = 5.0
            }

            Should -Invoke Test-HeadStartHost -ModuleName HeadStart -Times 3 -Exactly -ParameterFilter { $TimeoutSeconds -eq 3 -and $CommandTimeoutSeconds -eq 33 }
            Should -Invoke Invoke-HeadStartCollection -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                $InputObject.Count -eq 3 -and $MaxParallelHosts -eq 4 -and $ConnectTimeoutSeconds -eq 3 -and $CommandTimeoutSeconds -eq 33
            }
            Should -Invoke Invoke-HeadStartOsvMatching -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter {
                [string]$ApiUrl -eq 'https://osv.example.test/' -and $BatchSize -eq 50 -and $MaxParallelRequests -eq 2 -and
                $CachePath -like '*/cache' -and $CacheMaxAgeHours -eq 12 -and $TimeoutSeconds -eq 11 -and $MaxAttempts -eq 3 -and
                $RetryDelaySeconds -eq 5 -and $MaxRetryWaitSeconds -eq 60
            }
            Should -Invoke Invoke-HeadStartEnrichment -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $Config.AssumedCvss -eq 5.0 }
        }

        It 'passes the ssh configuration file to the host check and the collection' {
            $sshConfig = Join-Path -Path $TestDrive -ChildPath 'ssh_config'
            Set-Content -LiteralPath $sshConfig -Value 'IdentitiesOnly yes'

            $null = Invoke-Run -Setting @{ SshConfigPath = $sshConfig }

            Should -Invoke Test-HeadStartHost -ModuleName HeadStart -Times 3 -Exactly -ParameterFilter { $SshConfigPath -eq $sshConfig }
            Should -Invoke Invoke-HeadStartCollection -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $SshConfigPath -eq $sshConfig }
        }

        It 'stops before the first host when the ssh configuration file does not exist' {
            { Invoke-Run -Setting @{ SshConfigPath = (Join-Path -Path $TestDrive -ChildPath 'missing') } } |
                Should -Throw -ExpectedMessage "*'SshConfigPath'*must be the path of an existing file*"

            Should -Invoke Test-HeadStartHost -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'reads the configuration file, and -Setting wins over it' {
            $path = Join-Path -Path $TestDrive -ChildPath 'Run.psd1'
            Set-Content -LiteralPath $path -Value '@{ MaxParallelHosts = 7; ConnectTimeoutSeconds = 9 }'

            $null = Invoke-Run -Parameter @{ ConfigPath = $path } -Setting @{ MaxParallelHosts = 2 }

            Should -Invoke Invoke-HeadStartCollection -ModuleName HeadStart -Times 1 -Exactly -ParameterFilter { $MaxParallelHosts -eq 2 -and $ConnectTimeoutSeconds -eq 9 }
        }

        It 'reads a host list with semicolons, and uses DefaultPort for a host without a port' {
            $path = New-HostList -Line 'Address;User', 'host01.example.test;scanuser'

            $output = (Invoke-Run -Parameter @{ HostListPath = $path; Delimiter = ';'; PassThru = $true } -Setting @{ DefaultPort = 2200 }).Output

            $output[0].Hosts.Address | Should -Be 'host01.example.test'
            $output[0].Hosts.Port | Should -Be 2200
        }

        It 'passes the report settings to the reports' {
            $run = Invoke-Run -Setting @{ CsvDelimiter = ';'; HtmlMaxFindings = 1 }

            $csv = $run.Reports | Where-Object { $_.Extension -eq '.csv' }
            $html = $run.Reports | Where-Object { $_.Extension -eq '.html' }
            Get-Content -LiteralPath $csv.FullName -TotalCount 1 | Should -BeLike '"Score";"Status";*'
            Get-Content -LiteralPath $html.FullName -Raw | Should -Match 'the 1 most urgent of 2 findings'
        }
    }

    Context 'the files' {
        It 'writes one HTML report, one CSV report and one log, all named after the start of the run' {
            $run = Invoke-Run -Parameter @{ PassThru = $true }

            $name = 'HeadStart-{0:yyyyMMdd-HHmmss}' -f $run.Output[0].Start
            $run.Reports.Name | Sort-Object | Should -Be @("$name.csv", "$name.html")
            (Get-ChildItem -Path "$($run.Folder)/logs").Name | Should -Be "$name.log"
        }

        It 'writes the start, each host, the sources, the reports and the end to the log' {
            $log = (Invoke-Run).Log

            $log[0] | Should -Match '\[INFO\] The run started\.'
            $log -match '\[INFO\] Host host01\.example\.test:22: Ready \(Debian:12\)\.' | Should -HaveCount 1
            $log -match '\[WARNING\] Host host02\.example\.test:2222: PortUnreachable\. Port 2222 did not answer\.' | Should -HaveCount 1
            $log -match '\[INFO\] Source OSV: Fresh\.' | Should -HaveCount 1
            $log -match '\[WARNING\] Source KEV: Unavailable\. HTTP 503 after 4 attempts\.' | Should -HaveCount 1
            $log -match '\[INFO\] Wrote the report .*HeadStart-\d{8}-\d{6}\.html' | Should -HaveCount 1
            $log -match '\[INFO\] Wrote the report .*HeadStart-\d{8}-\d{6}\.csv' | Should -HaveCount 1
            $log[-1] | Should -Match '\[INFO\] The run ended\.'
        }
    }

    Context 'on the screen' {
        It 'shows the status of every host and where the reports and the log are' {
            $run = Invoke-Run

            $run.Screen -match '^  host01\.example\.test:22 +Ready \(Debian:12\)$' | Should -HaveCount 1
            $run.Screen -match '^  host02\.example\.test:2222 +PortUnreachable: Port 2222 did not answer\.$' | Should -HaveCount 1
            $run.Screen -match '^  host03\.example\.test:22 +Ready \(Debian:12\)$' | Should -HaveCount 1
            $run.Screen | Should -Contain '2 of 3 hosts scanned:'
            foreach ($report in $run.Reports) {
                $run.Screen -like "*$($report.FullName)" | Should -HaveCount 1
            }
            $run.Screen -match 'Log: +.*HeadStart-\d{8}-\d{6}\.log$' | Should -HaveCount 1
        }

        It 'shows nothing with -InformationAction Ignore, for a scheduled run' {
            $run = Invoke-Run -Parameter @{ InformationAction = 'Ignore' }

            $run.Screen | Should -HaveCount 0
            $run.Reports | Should -HaveCount 2
        }

        It 'shows a progress bar during the host check, and closes it' {
            $null = Invoke-Run

            $script:progress | Should -Be @(
                'Checking hosts | 0 of 3 host(s) checked, 0%'
                'Checking hosts | 1 of 3 host(s) checked, 33%'
                'Checking hosts | 2 of 3 host(s) checked, 67%'
                'Checking hosts | closed'
            )
        }
    }

    Context 'problems during the run' {
        It 'still writes both reports when every host failed, without findings' {
            $path = New-HostList -Line 'Address,User', 'host02.example.test,scanuser'

            $run = Invoke-Run -Parameter @{ HostListPath = $path; PassThru = $true }

            $run.Reports | Should -HaveCount 2
            $run.Errors | Should -HaveCount 0
            $run.Output[0].HostsScanned | Should -Be 0
            $run.Output[0].Findings.Count | Should -Be 0
            $run.Output[0].Sources.Count | Should -Be 0
            $run.Screen | Should -Contain '0 of 1 host scanned:'
        }

        It 'shows and logs a warning and an error of a step, and goes on' {
            Mock Invoke-HeadStartEnrichment -ModuleName HeadStart {
                Write-Warning -Message 'The CISA KEV catalog could not be read.'
                Write-Error -Message 'The cache file could not be written.' -ErrorId 'HeadStartCacheWriteFailed'
                @{ Findings = @(); Sources = @() }
            }

            $run = Invoke-Run

            $run.Warnings.Message | Should -Be 'The CISA KEV catalog could not be read.'
            $run.Errors | Should -HaveCount 1
            $run.Errors[0].FullyQualifiedErrorId | Should -BeLike 'HeadStartCacheWriteFailed*'
            $run.Log -match '\[WARNING\] The CISA KEV catalog could not be read\.' | Should -HaveCount 1
            $run.Log -match '\[ERROR\] The cache file could not be written\.' | Should -HaveCount 1
            $run.Reports | Should -HaveCount 2
        }

        It 'still writes the CSV report when the HTML report cannot be written, and shows only the CSV report' {
            Mock Export-HeadStartHtmlReport -ModuleName HeadStart {
                Write-Error -Message 'HeadStart could not write the report.' -ErrorId 'HeadStartReportWriteFailed'
            }

            $run = Invoke-Run

            $run.Reports.Extension | Should -Be '.csv'
            $run.Errors | Should -HaveCount 1
            $run.Screen -match '\.html' | Should -HaveCount 0
            $run.Log -match '\[ERROR\] HeadStart could not write the report\.' | Should -HaveCount 1
        }

        It 'stops when no host can be checked at all, closes the progress bar and logs the reason' {
            Mock Test-HeadStartHost -ModuleName HeadStart { throw 'The ssh program was not found.' }

            { Invoke-Run } | Should -Throw -ExpectedMessage 'The ssh program was not found.'

            $script:progress[-1] | Should -BeExactly 'Checking hosts | closed'
            (Get-LastLog)[-1] | Should -Match '\[ERROR\] The run stopped: The ssh program was not found\.'
        }
    }

    Context 'problems before the first host' {
        AfterEach {
            Should -Invoke Test-HeadStartHost -ModuleName HeadStart -Times 0 -Exactly
        }

        It 'stops when the folder of <Name> cannot be used' -ForEach @(
            @{ Name = 'LogPath' }
            @{ Name = 'ReportPath' }
        ) {
            $blocked = Join-Path -Path $TestDrive -ChildPath "blocked-$Name"
            Set-Content -LiteralPath $blocked -Value 'not a folder'

            { Invoke-Run -Setting @{ $Name = $blocked } } | Should -Throw -ExpectedMessage "*of the setting ${Name}:*"
        }

        It 'stops with every problem in the host list, and logs them' {
            $path = New-HostList -Line 'Address,User,Port', 'host01.example.test,scanuser,99999', '-oProxyCommand=x,scanuser,'

            { Invoke-Run -Parameter @{ HostListPath = $path } } | Should -Throw -ExpectedMessage '*Row 2*Row 3*'

            (Get-LastLog)[-1] | Should -Match '\[ERROR\] The run stopped: Host list .* has invalid rows'
        }

        It 'stops when a setting is not valid' {
            { Invoke-Run -Setting @{ MaxParallelHosts = 0 } } | Should -Throw -ExpectedMessage "*'MaxParallelHosts' in the overrides must be a whole number from 1 to 64*"
        }

        It 'stops when the configuration file does not exist' {
            { Invoke-Run -Parameter @{ ConfigPath = (Join-Path -Path $TestDrive -ChildPath 'Missing.psd1') } } | Should -Throw -ExpectedMessage '*does not exist*'
        }

        It 'refuses <Name>' -ForEach @(
            @{ Name = 'an empty host list path'; Parameter = @{ HostListPath = '' } }
            @{ Name = 'a host list that is not a CSV file'; Parameter = @{ HostListPath = 'hosts.txt' } }
            @{ Name = 'a configuration file that is not a psd1 file'; Parameter = @{ ConfigPath = 'config.json' } }
            @{ Name = 'another delimiter'; Parameter = @{ Delimiter = '|' } }
        ) {
            { Invoke-Run -Parameter $Parameter } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
