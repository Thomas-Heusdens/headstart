# Integration test: one complete run of Invoke-HeadStart against the Docker test hosts in docker/,
# with nothing mocked. It needs Docker, the OpenSSH client and internet access (OSV, NVD and KEV).
# The key, the ssh configuration, the cache and the reports live in TestDrive, so the test never
# reads or changes the ssh files of the user, and every run starts with an empty cache.

BeforeDiscovery {
    $script:expected = Import-PowerShellDataFile -Path (Join-Path -Path $PSScriptRoot -ChildPath 'ExpectedVulnerabilities.psd1')
}

Describe 'Invoke-HeadStart against the Docker test hosts' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs docker compose for the test hosts and returns its output.
        .DESCRIPTION
            Throws an error with the last lines of the output when docker compose fails.
        .PARAMETER Argument
            The arguments after "docker compose -f <file>".
        .EXAMPLE
            Invoke-Compose -Argument 'down'
            Stops and removes the test hosts.
        #>
        function script:Invoke-Compose {
            param([string[]]$Argument)

            $output = @(docker compose -f $script:composeFile @Argument 2>&1 | ForEach-Object { "$_" })
            if ($LASTEXITCODE -ne 0) {
                throw "docker compose $($Argument[0]) failed with exit code ${LASTEXITCODE}: $(($output | Select-Object -Last 10) -join ' ')"
            }
            $output
        }

        $script:composeFile = Join-Path -Path $PSScriptRoot -ChildPath '../../docker/compose.yaml'
        $script:savedPublicKey = $env:HEADSTART_TEST_PUBLIC_KEY
        $script:hostsStarted = $false

        foreach ($program in 'docker', 'ssh', 'ssh-keygen') {
            if (-not (Get-Command -Name $program -CommandType Application -ErrorAction Ignore)) {
                throw "The integration test needs the program '$program', which was not found. Install it, make sure it is on the PATH and start the test again."
            }
        }
        $null = docker info 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw 'Docker does not answer. Start Docker, wait until it is running and start the test again.'
        }

        # A new key for every run, without a passphrase, because ssh runs with BatchMode.
        $keyFile = Join-Path -Path $TestDrive -ChildPath 'id_ed25519'
        $keyOutput = ssh-keygen -q -t ed25519 -N '' -C 'headstart-test' -f $keyFile 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "ssh-keygen could not make a key: $keyOutput"
        }
        $env:HEADSTART_TEST_PUBLIC_KEY = Get-Content -LiteralPath "$keyFile.pub"

        $script:hostsStarted = $true
        $null = Invoke-Compose -Argument 'up', '--build', '--force-recreate', '--wait'

        # The host keys come from inside the containers, so ssh really checks them. Nothing listens
        # on port 2239: that host is unreachable on purpose.
        $ports = [ordered]@{ 'debian13' = 2231; 'ubuntu2404' = 2232; 'debian12-old' = 2233 }
        $knownHosts = foreach ($service in $ports.Keys) {
            $hostKey = Invoke-Compose -Argument 'exec', '-T', $service, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub'
            $keyType, $keyText = ("$hostKey" -split ' ')[0..1]
            "[127.0.0.1]:$($ports[$service]) $keyType $keyText"
        }
        $knownHostsFile = Join-Path -Path $TestDrive -ChildPath 'known_hosts'
        Set-Content -LiteralPath $knownHostsFile -Value $knownHosts

        $sshConfigFile = Join-Path -Path $TestDrive -ChildPath 'ssh_config'
        Set-Content -LiteralPath $sshConfigFile -Value @(
            "IdentityFile `"$($keyFile -replace '\\', '/')`""
            'IdentitiesOnly yes'
            "UserKnownHostsFile `"$($knownHostsFile -replace '\\', '/')`""
            'GlobalKnownHostsFile none'
        )

        $hostListFile = Join-Path -Path $TestDrive -ChildPath 'hosts.csv'
        Set-Content -LiteralPath $hostListFile -Value @(
            'Address,User,Port'
            foreach ($port in @($ports.Values) + 2239) { "127.0.0.1,scanuser,$port" }
        )

        $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../src/HeadStart/HeadStart.psd1'
        Import-Module -Name $manifestPath -Force -ErrorAction Stop
        $script:reportFolder = Join-Path -Path $TestDrive -ChildPath 'reports'
        $settings = @{
            SshConfigPath = $sshConfigFile
            LogPath       = Join-Path -Path $TestDrive -ChildPath 'logs'
            ReportPath    = $script:reportFolder
            CachePath     = Join-Path -Path $TestDrive -ChildPath 'cache'
        }
        $script:result = Invoke-HeadStart -HostListPath $hostListFile -Setting $settings -PassThru -WarningAction SilentlyContinue -InformationAction Ignore
        $script:oldHostFindings = @($script:result.Findings | Where-Object { $_.Package.Host.Port -eq 2233 })
    }

    AfterAll {
        # Pester also runs this when BeforeAll stopped with an error.
        try {
            if ($script:hostsStarted) {
                $null = Invoke-Compose -Argument 'down'
            }
        } finally {
            $env:HEADSTART_TEST_PUBLIC_KEY = $script:savedPublicKey
            Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
        }
    }

    Context 'the hosts' {
        It 'scans the host on port <Port> as <Ecosystem>' -ForEach @(
            @{ Port = 2231; Ecosystem = 'Debian:13' }
            @{ Port = 2232; Ecosystem = 'Ubuntu:24.04:LTS' }
            @{ Port = 2233; Ecosystem = 'Debian:12' }
        ) {
            $scanned = $script:result.Hosts | Where-Object Port -EQ $Port

            $scanned.Status | Should -Be 'Ready' -Because $scanned.Reason
            $scanned.Ecosystem | Should -Be $Ecosystem
            @($script:result.Packages | Where-Object { $_.Host.Port -eq $Port }).Count | Should -BeGreaterThan 50
        }

        It 'reports the host that does not answer, with the reason' {
            $unreachable = $script:result.Hosts | Where-Object Port -EQ 2239

            $unreachable.Status | Should -Be 'PortUnreachable'
            $unreachable.Reason | Should -BeLike "Port 2239 on '127.0.0.1' did not answer*"
            $script:result.HostsTotal | Should -Be 4
            $script:result.HostsScanned | Should -Be 3
        }
    }

    Context 'the running services' {
        It 'sees which packages run a service on the host with systemd' {
            $packages = @($script:result.Packages | Where-Object { $_.Host.Port -eq 2231 })

            ($packages | Where-Object Name -EQ 'openssh-server').Running | Should -Be 'Yes'
            ($packages | Where-Object Name -EQ 'systemd').Running | Should -Be 'Yes'
            ($packages | Where-Object Name -EQ 'bash').Running | Should -Be 'No'
        }

        It 'says Unknown, never No, on the host on port <_> without systemd' -ForEach 2232, 2233 {
            $port = $_
            $running = $script:result.Packages | Where-Object { $_.Host.Port -eq $port } | ForEach-Object Running | Sort-Object -Unique

            $running | Should -Be 'Unknown'
        }
    }

    Context 'the data sources' {
        It 'gets live data from <_>' -ForEach 'OSV', 'NVD', 'KEV' {
            $name = $_
            $source = $script:result.Sources | Where-Object Name -EQ $name

            $source.Status | Should -Be 'Fresh' -Because "the test needs $name, which says: $($source.Reason)"
        }
    }

    Context 'the vulnerabilities of the old host' {
        It 'finds <Cve> in <SourceName> <SourceVersion>, fixed in <FixedVersion>' -ForEach $script:expected.MustFind {
            $findings = @($script:oldHostFindings | Where-Object { $_.Cve -eq $Cve -and $_.Package.SourceName -eq $SourceName })

            $findings.Count | Should -BeGreaterThan 0
            $findings.Status | Sort-Object -Unique | Should -Be 'Vulnerable'
            $findings | ForEach-Object { $_.Package.SourceVersion } | Sort-Object -Unique | Should -BeExactly $SourceVersion
            $findings.FixedVersion | Sort-Object -Unique | Should -BeExactly $FixedVersion
        }

        It 'marks <Cve> as actively exploited' -ForEach @($script:expected.MustFind | Where-Object { $_.ContainsKey('OnKev') }) {
            $findings = @($script:oldHostFindings | Where-Object { $_.Cve -eq $Cve })

            $findings.Count | Should -BeGreaterThan 0
            $findings.OnKev | Sort-Object -Unique | Should -Be $OnKev
        }

        It 'does not report <Cve>, which is fixed in the installed <SourceName>' -ForEach $script:expected.MustNotFind {
            # The package must be there: a package that was never collected has no findings either.
            @($script:result.Packages | Where-Object { $_.Host.Port -eq 2233 -and $_.SourceName -eq $SourceName }).Count | Should -BeGreaterThan 0
            @($script:oldHostFindings | Where-Object { $_.Cve -eq $Cve }).Count | Should -Be 0
        }
    }

    Context 'the action list and the reports' {
        It 'has one update for glibc on the old host, with the exploited CVE' {
            $actions = @($script:result.Actions | Where-Object { $_.Type -eq 'Update' -and $_.Ecosystem -eq 'Debian:12' -and $_.SourceName -eq 'glibc' })

            $actions.Count | Should -Be 1
            $actions[0].KevCves | Should -Contain 'CVE-2023-4911'
            $actions[0].Hosts.Port | Should -Be 2233
        }

        It 'writes every finding to the CSV report' {
            $csvFile = @(Get-ChildItem -LiteralPath $script:reportFolder -Filter '*.csv')

            $csvFile.Count | Should -Be 1
            @(Import-Csv -LiteralPath $csvFile[0].FullName).Count | Should -Be $script:result.Findings.Count
        }

        It 'names the exploited CVE and the host that does not answer in the HTML report' {
            $htmlFile = @(Get-ChildItem -LiteralPath $script:reportFolder -Filter '*.html')

            $htmlFile.Count | Should -Be 1
            $html = Get-Content -LiteralPath $htmlFile[0].FullName -Raw
            $html | Should -BeLike '*CVE-2023-4911*'
            $html | Should -BeLike '*Port 2239 on*did not answer*'
        }
    }
}
