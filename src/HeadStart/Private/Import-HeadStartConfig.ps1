<#
.SYNOPSIS
    Reads the HeadStart settings and returns them as a HeadStart.Config object.
.DESCRIPTION
    Starts from the default value of every setting, then applies the settings in the
    configuration file (if -Path is given), then the overrides (if -Override is given), so an
    override wins over the file and the file wins over the default. A setting that is left out
    keeps its default.

    Every value is checked for its type and limits. CommandTimeoutSeconds must be at least
    ConnectTimeoutSeconds, and at least one of the three score weights must be more than 0. A
    setting that takes a number with decimals, such as AssumedCvss, accepts 7 as well as 7.0 and
    is always returned as a double. SshConfigPath must be an existing file, or empty, and is
    returned as a full path. An unknown setting is refused, so a typo in a setting name,
    or a password or key put in the file, stops the run instead of being ignored. The problems
    found are reported together in one error, without repeating the value of a refused setting.

    The file is read with Import-PowerShellDataFile, which only accepts data: a file that runs
    a command is refused.
.PARAMETER Path
    Path of a configuration file (.psd1) that holds one hashtable of settings. Leave it out to
    use only the defaults.
.PARAMETER Override
    Settings that win over the file and the defaults, for example the values of parameters
    given on the command line. The same checks apply as for the file.
.EXAMPLE
    Import-HeadStartConfig -Path 'config/HeadStart.Config.psd1'

    Returns the settings from the file; settings it leaves out get their default.
.EXAMPLE
    Import-HeadStartConfig -Path 'config/HeadStart.Config.psd1' -Override @{ LogLevel = 'Verbose' }

    Returns the settings from the file, with LogLevel set to Verbose whatever the file says.
#>
function Import-HeadStartConfig {
    [CmdletBinding()]
    [OutputType('HeadStart.Config')]
    param (
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('\.psd1$')]
        [string]$Path,

        [ValidateNotNull()]
        [hashtable]$Override = @{}
    )

    # Every setting with its default, its type and its limits. This is the only place where the
    # defaults are defined; config/HeadStart.Config.psd1 lists the same values for the user.
    $settings = [ordered]@{
        DefaultPort                   = @{ Default = 22; Type = [int]; Minimum = 1; Maximum = 65535 }
        SshConfigPath                 = @{ Default = ''; Type = [string]; ExistingFile = $true; Rule = 'the path of an existing file, or empty to use your own ssh configuration' }
        LogPath                       = @{ Default = 'logs'; Type = [string] }
        LogLevel                      = @{ Default = 'Info'; Type = [string]; Allowed = @('Error', 'Warning', 'Info', 'Verbose') }
        ConnectTimeoutSeconds         = @{ Default = 5; Type = [int]; Minimum = 1; Maximum = 60 }
        CommandTimeoutSeconds         = @{ Default = 60; Type = [int]; Minimum = 5; Maximum = 600 }
        MaxParallelHosts              = @{ Default = 10; Type = [int]; Minimum = 1; Maximum = 64 }
        HttpTimeoutSeconds            = @{ Default = 30; Type = [int]; Minimum = 1; Maximum = 300 }
        HttpMaxAttempts               = @{ Default = 4; Type = [int]; Minimum = 1; Maximum = 10 }
        HttpRetryDelaySeconds         = @{ Default = 2; Type = [int]; Minimum = 1; Maximum = 60 }
        HttpMaxRetryWaitSeconds       = @{ Default = 120; Type = [int]; Minimum = 1; Maximum = 3600 }
        CachePath                     = @{ Default = 'cache'; Type = [string] }
        CacheMaxAgeHours              = @{ Default = 24; Type = [int]; Minimum = 1; Maximum = 720 }
        NvdApiKeySecretName           = @{ Default = 'HeadStart-NvdApiKey'; Type = [string] }
        NvdIntervalMilliseconds       = @{ Default = 6000; Type = [int]; Minimum = 100; Maximum = 60000 }
        NvdApiKeyIntervalMilliseconds = @{ Default = 600; Type = [int]; Minimum = 100; Maximum = 60000 }
        NvdApiUrl                     = @{ Default = 'https://services.nvd.nist.gov'; Type = [string]; HttpsAddress = $true }
        NvdBatchSize                  = @{ Default = 100; Type = [int]; Minimum = 1; Maximum = 100 }
        OsvApiUrl                     = @{ Default = 'https://api.osv.dev'; Type = [string]; HttpsAddress = $true }
        OsvBatchSize                  = @{ Default = 1000; Type = [int]; Minimum = 1; Maximum = 1000 }
        OsvMaxParallelRequests        = @{ Default = 8; Type = [int]; Minimum = 1; Maximum = 32 }
        KevCatalogUrl                 = @{ Default = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'; Type = [string]; HttpsAddress = $true }
        AssumedCvss                   = @{ Default = 7.0; Type = [double]; Minimum = 0.0; Maximum = 10.0 }
        ScoreWeightSeverity           = @{ Default = 0.5; Type = [double]; Minimum = 0.0; Maximum = 100.0 }
        ScoreWeightKev                = @{ Default = 0.3; Type = [double]; Minimum = 0.0; Maximum = 100.0 }
        ScoreWeightUsage              = @{ Default = 0.2; Type = [double]; Minimum = 0.0; Maximum = 100.0 }
        ReportPath                    = @{ Default = 'reports'; Type = [string] }
        CsvDelimiter                  = @{ Default = ','; Type = [string]; Allowed = @(',', ';'); Rule = 'a comma (,) or a semicolon (;)' }
        HtmlMaxFindings               = @{ Default = 10000; Type = [int]; Minimum = 1; Maximum = 100000 }
    }

    # The sources of settings, lowest priority first: each one overwrites the values before it.
    $layers = [System.Collections.Generic.List[hashtable]]::new()

    if ($PSBoundParameters.ContainsKey('Path')) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "Configuration file '$Path' does not exist. Pass the path of a HeadStart.Config.psd1 file, or leave out -Path to use the defaults."
        }

        try {
            # -ErrorAction Stop: a file with a syntax error otherwise gives a non-terminating
            # error that catch does not see.
            $fromFile = Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop
        } catch {
            throw "Configuration file '$Path' could not be read: $($_.Exception.Message) It must hold one hashtable of settings, such as @{ DefaultPort = 22 }, with no commands or variables."
        }

        $layers.Add(@{ Name = "configuration file '$Path'"; Values = $fromFile })
    }
    $layers.Add(@{ Name = 'overrides'; Values = $Override })

    $values = [ordered]@{}
    foreach ($name in $settings.Keys) {
        $values[$name] = $settings[$name].Default
    }

    $problems = [System.Collections.Generic.List[string]]::new()

    foreach ($layer in $layers) {
        foreach ($key in $layer.Values.Keys) {
            # Setting names ignore case; $name gets the spelling from the table, so the output
            # always has the same field names.
            $name = @($settings.Keys).Where({ $_ -eq $key }, 'First')[0]
            if ($null -eq $name) {
                # The value is never shown: an unknown setting may hold a secret.
                $problems.Add("'$key' in the $($layer.Name) is not a known setting. Known settings: $($settings.Keys -join ', ').")
                continue
            }

            $setting = $settings[$name]
            $value = $layer.Values[$key]

            if ($setting.Type -eq [double]) {
                # A number without a decimal point, such as 7, is read from the file as an int.
                # Text, $true and other types are refused; the value is kept as a double.
                $isValid = $value -is [double] -or $value -is [int]
                if ($isValid) {
                    $value = [double]$value
                }
            } else {
                $isValid = $value -is $setting.Type
            }
            if ($isValid -and $setting.ContainsKey('ExistingFile')) {
                # Empty means the setting is not used. The path is made absolute here, because a
                # program that HeadStart starts can have another current folder.
                if ($value -ne '') {
                    $isValid = Test-Path -LiteralPath $value -PathType Leaf
                    if ($isValid) {
                        $value = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($value)
                    }
                }
            } elseif ($isValid -and $value -is [string]) {
                $isValid = -not [string]::IsNullOrWhiteSpace($value)
            }
            if ($isValid -and $setting.ContainsKey('Minimum')) {
                $isValid = $value -ge $setting.Minimum -and $value -le $setting.Maximum
            }
            if ($isValid -and $setting.ContainsKey('Allowed')) {
                $isValid = $value -in $setting.Allowed
            }
            if ($isValid -and $setting.ContainsKey('HttpsAddress')) {
                # A base address: HeadStart adds the path of each request to it, so a query or a
                # fragment would end up in the middle of the address.
                $address = $null
                $isValid = [uri]::TryCreate($value, [System.UriKind]::Absolute, [ref]$address) -and
                $address.Scheme -eq 'https' -and $address.Host -ne '' -and
                $address.Query -eq '' -and $address.Fragment -eq ''
            }

            if (-not $isValid) {
                if ($setting.ContainsKey('Rule')) {
                    # A text of its own, because a list such as ',, ;' cannot be read.
                    $rule = $setting.Rule
                } elseif ($setting.ContainsKey('Allowed')) {
                    $rule = "one of: $($setting.Allowed -join ', ')"
                } elseif ($setting.ContainsKey('HttpsAddress')) {
                    $rule = 'an absolute https address without a query or fragment, such as https://api.osv.dev'
                } elseif ($setting.Type -eq [int]) {
                    $rule = "a whole number from $($setting.Minimum) to $($setting.Maximum)"
                } elseif ($setting.Type -eq [double]) {
                    $rule = "a number from $($setting.Minimum) to $($setting.Maximum)"
                } else {
                    $rule = 'text that is not empty'
                }
                $problems.Add("'$name' in the $($layer.Name) must be $rule.")
                continue
            }

            $values[$name] = $value
        }
    }

    # Settings that depend on each other: checked on the final values, after every layer, and
    # only when each value is valid on its own.
    if ($problems.Count -eq 0) {
        # A command includes its connection, so its time limit cannot be shorter.
        if ($values.CommandTimeoutSeconds -lt $values.ConnectTimeoutSeconds) {
            $problems.Add("'CommandTimeoutSeconds' ($($values.CommandTimeoutSeconds)) must be at least 'ConnectTimeoutSeconds' ($($values.ConnectTimeoutSeconds)), because the time for a command on a host includes the connection.")
        }

        # The score is divided by the sum of the weights, calculated as a decimal, so that sum
        # cannot be 0.
        $weightSum = [decimal]$values.ScoreWeightSeverity + [decimal]$values.ScoreWeightKev + [decimal]$values.ScoreWeightUsage
        if ($weightSum -eq 0) {
            $problems.Add("At least one of 'ScoreWeightSeverity', 'ScoreWeightKev' and 'ScoreWeightUsage' must be more than 0, because the score is divided by their sum.")
        }
    }

    if ($problems.Count -gt 0) {
        throw "The HeadStart configuration is invalid. Fix these settings:`n- $($problems -join "`n- ")"
    }

    $output = [ordered]@{ PSTypeName = 'HeadStart.Config' }
    foreach ($name in $values.Keys) {
        $output[$name] = $values[$name]
    }
    [PSCustomObject]$output
}
