# Tests for Import-HeadStartHostList: reads and checks the CSV file with the hosts to scan.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'Import-HeadStartHostList' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Import-HeadStartHostList inside the module.
        .DESCRIPTION
            Import-HeadStartHostList is a private function, so it can only be called inside the module.
            The result is wrapped in an object, so the List it returns reaches the test unchanged,
            together with the warnings it wrote.
        .PARAMETER Parameters
            The parameters for Import-HeadStartHostList, as a hashtable for splatting. DefaultPort
            is 22 unless the hashtable sets it.
        .EXAMPLE
            Invoke-ImportHostList -Parameters @{ Path = $path }
            Returns an object with the hosts in Hosts and the warnings in Warnings.
        #>
        function script:Invoke-ImportHostList {
            param([hashtable]$Parameters)

            $splat = @{ DefaultPort = 22 }
            foreach ($key in $Parameters.Keys) {
                $splat[$key] = $Parameters[$key]
            }

            InModuleScope HeadStart -Parameters @{ Splat = $splat } {
                param($Splat)
                $hostList = Import-HeadStartHostList @Splat -WarningAction SilentlyContinue -WarningVariable hostListWarnings
                [PSCustomObject]@{ Hosts = $hostList; Warnings = @($hostListWarnings) }
            }
        }

        <#
        .SYNOPSIS
            Test helper: writes a host list to TestDrive and returns its path.
        .DESCRIPTION
            Each line of the array becomes one line of the file, so line numbers are easy to count.
        .PARAMETER Lines
            The lines of the file, header first.
        .PARAMETER Name
            The file name, hosts.csv by default.
        .PARAMETER Encoding
            The file encoding, UTF-8 without a byte order mark by default.
        .EXAMPLE
            New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser'
            Returns the path of a host list with one host.
        #>
        function script:New-HostFile {
            param([string[]]$Lines, [string]$Name = 'hosts.csv', [string]$Encoding = 'utf8NoBOM')

            $filePath = Join-Path -Path $TestDrive -ChildPath $Name
            Set-Content -LiteralPath $filePath -Value $Lines -Encoding $Encoding
            $filePath
        }

        <#
        .SYNOPSIS
            Test helper: returns the message of the error Import-HeadStartHostList throws.
        .DESCRIPTION
            Several tests check more than one part of the same message.
        .PARAMETER Parameters
            The parameters for Import-HeadStartHostList.
        .EXAMPLE
            Get-ImportError -Parameters @{ Path = $path }
            Returns the error message, or 'no error'.
        #>
        function script:Get-ImportError {
            param([hashtable]$Parameters)

            try {
                $null = Invoke-ImportHostList -Parameters $Parameters
                'no error'
            } catch {
                $_.Exception.Message
            }
        }
    }

    Context 'with a valid host list' {
        It 'returns a List of HeadStart.Host objects in file order' {
            $path = New-HostFile -Lines 'Address,User,Port', 'host01.example.test,scanuser,22', '192.0.2.10,scanuser,2222'

            $result = Invoke-ImportHostList -Parameters @{ Path = $path }

            $result.Hosts.GetType().Name | Should -Be 'List`1'
            $result.Hosts.Count | Should -Be 2
            $result.Hosts[0].PSObject.TypeNames | Should -Contain 'HeadStart.Host'
            $result.Hosts.Address -join ',' | Should -Be 'host01.example.test,192.0.2.10'
        }

        It 'sets Address, Port and User, with status NotChecked' {
            $path = New-HostFile -Lines 'Address,User,Port', '192.0.2.10,scanuser,2222'

            $hostObject = (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts[0]

            $hostObject.Address | Should -Be '192.0.2.10'
            $hostObject.Port | Should -Be 2222
            $hostObject.User | Should -Be 'scanuser'
            $hostObject.Status | Should -Be 'NotChecked'
        }

        It 'uses the default port when the Port cell is empty' {
            $path = New-HostFile -Lines 'Address,User,Port', 'host01.example.test,scanuser,'

            $result = Invoke-ImportHostList -Parameters @{ Path = $path; DefaultPort = 2200 }

            $result.Hosts[0].Port | Should -Be 2200
        }

        It 'uses the default port when there is no Port column' {
            $path = New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser'

            $result = Invoke-ImportHostList -Parameters @{ Path = $path; DefaultPort = 2200 }

            $result.Hosts[0].Port | Should -Be 2200
        }

        It 'accepts the columns in any order and any case' {
            $path = New-HostFile -Lines 'PORT,user,Address', '2222,scanuser,host01.example.test'

            $hostObject = (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts[0]

            $hostObject.Address | Should -Be 'host01.example.test'
            $hostObject.User | Should -Be 'scanuser'
            $hostObject.Port | Should -Be 2222
        }

        It 'removes spaces around the values' {
            $path = New-HostFile -Lines 'Address , User , Port', ' host01.example.test , scanuser , 22 '

            $hostObject = (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts[0]

            $hostObject.Address | Should -Be 'host01.example.test'
            $hostObject.User | Should -Be 'scanuser'
        }

        It 'accepts quoted values' {
            $path = New-HostFile -Lines '"Address","User","Port"', '"host01.example.test","scanuser","22"'

            (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts[0].Address | Should -Be 'host01.example.test'
        }

        It 'skips blank lines' {
            $path = New-HostFile -Lines 'Address,User', '', 'host01.example.test,scanuser', '   ', 'host02.example.test,scanuser'

            (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts.Count | Should -Be 2
        }

        It 'reads a file separated by semicolons with -Delimiter ;' {
            $path = New-HostFile -Lines 'Address;User;Port', 'host01.example.test;scanuser;2222'

            $hostObject = (Invoke-ImportHostList -Parameters @{ Path = $path; Delimiter = ';' }).Hosts[0]

            $hostObject.Address | Should -Be 'host01.example.test'
            $hostObject.Port | Should -Be 2222
        }

        It 'reads a UTF-8 file with a byte order mark' {
            $path = New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser' -Encoding 'utf8BOM'

            (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts[0].Address | Should -Be 'host01.example.test'
        }

        It 'accepts an IPv6 address' {
            $path = New-HostFile -Lines 'Address,User', '2001:db8::10,scanuser'

            (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts[0].Address | Should -Be '2001:db8::10'
        }
    }

    Context 'with duplicate hosts' {
        It 'keeps one host when a row repeats an earlier one, and warns with both row numbers' {
            $path = New-HostFile -Lines 'Address,User,Port', 'host01.example.test,scanuser,22', 'HOST01.example.test,scanuser,22'

            $result = Invoke-ImportHostList -Parameters @{ Path = $path }

            $result.Hosts.Count | Should -Be 1
            $result.Warnings.Count | Should -Be 1
            $result.Warnings[0].Message | Should -BeLike '*Row 3*row 2*'
        }

        It 'treats an empty Port cell as the default port when it compares rows' {
            $path = New-HostFile -Lines 'Address,User,Port', 'host01.example.test,scanuser,22', 'host01.example.test,scanuser,'

            (Invoke-ImportHostList -Parameters @{ Path = $path }).Hosts.Count | Should -Be 1
        }

        It 'keeps both hosts when only the port differs' {
            $path = New-HostFile -Lines 'Address,User,Port', 'localhost,scanuser,2201', 'localhost,scanuser,2202'

            $result = Invoke-ImportHostList -Parameters @{ Path = $path }

            $result.Hosts.Count | Should -Be 2
            $result.Warnings.Count | Should -Be 0
        }

        It 'throws when the same address and port appear with another user' {
            $path = New-HostFile -Lines 'Address,User,Port', 'host01.example.test,scanuser,22', 'host01.example.test,otheruser,22'

            $message = Get-ImportError -Parameters @{ Path = $path }

            $message | Should -BeLike '*Row 3:*same address and port as row 2*another user*'
        }
    }

    Context 'with a file that cannot be used' {
        It 'throws when the file does not exist' {
            $path = Join-Path -Path $TestDrive -ChildPath 'missing.csv'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike "*'$path' does not exist*"
        }

        It 'throws when the file is empty' {
            $path = New-HostFile -Lines @()

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike '*is empty*Address,User,Port*'
        }

        It 'throws when the file has a header but no hosts' {
            $path = New-HostFile -Lines 'Address,User,Port', ''

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike '*has no hosts*'
        }
    }

    Context 'with an invalid header' {
        It 'throws when the required column <Column> is missing' -ForEach @(
            @{ Column = 'Address'; Header = 'User,Port' }
            @{ Column = 'User'; Header = 'Address,Port' }
        ) {
            $path = New-HostFile -Lines $Header, 'x,y'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike "*required column '$Column' is missing*"
        }

        It 'rejects an unknown column and lists the known ones' {
            $path = New-HostFile -Lines 'Address,User,Notes', 'host01.example.test,scanuser,web server'

            $message = Get-ImportError -Parameters @{ Path = $path }

            $message | Should -BeLike "*'Notes' is not a known column. Known columns: Address, User, Port.*"
            $message | Should -Not -BeLike '*password*'
        }

        It 'rejects a password column with a warning about secrets, without showing its values' {
            $path = New-HostFile -Lines 'Address,User,Password', 'host01.example.test,scanuser,not-a-real-password'

            $message = Get-ImportError -Parameters @{ Path = $path }

            $message | Should -BeLike "*'Password' is not a known column*"
            $message | Should -BeLike '*Never put passwords or keys in the host list*'
            $message | Should -Not -BeLike '*not-a-real-password*'
        }

        It 'treats <Column> as a column that may hold a secret' -ForEach @(
            @{ Column = 'pwd' }
            @{ Column = 'Wachtwoord' }
            @{ Column = 'SshKey' }
            @{ Column = 'ApiToken' }
        ) {
            $path = New-HostFile -Lines "Address,User,$Column", 'host01.example.test,scanuser,x'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike '*Never put passwords or keys in the host list*'
        }

        It 'rejects a column that appears twice' {
            $path = New-HostFile -Lines 'Address,User,address', 'host01.example.test,scanuser,x'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike "*'Address' appears more than once*"
        }

        It 'rejects a column without a name' {
            $path = New-HostFile -Lines 'Address,,User', 'host01.example.test,x,scanuser'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike '*Column 2 in the header has no name*'
        }

        It 'suggests -Delimiter ; when the file is separated by semicolons' {
            $path = New-HostFile -Lines 'Address;User;Port', 'host01.example.test;scanuser;22'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike "*separated by ';'*-Delimiter ';'*"
        }

        It 'suggests the comma when -Delimiter ; is used on a comma file' {
            $path = New-HostFile -Lines 'Address,User,Port', 'host01.example.test,scanuser,22'

            Get-ImportError -Parameters @{ Path = $path; Delimiter = ';' } | Should -BeLike "*separated by ','*-Delimiter ','*"
        }
    }

    Context 'with invalid rows' {
        It 'rejects <Description>' -ForEach @(
            @{ Description = 'an empty address'; Line = ',scanuser,22'; Expected = '*Row 2: Address is empty.*' }
            @{ Description = 'an empty user'; Line = 'host01.example.test,,22'; Expected = '*Row 2: User is empty.*' }
            @{ Description = 'an invalid address'; Line = '-oProxyCommand=calc,scanuser,22'; Expected = "*Row 2: '-oProxyCommand=calc' is not a valid IPv4 address, IPv6 address or host name.*" }
            @{ Description = 'an invalid user'; Line = 'host01.example.test,ScanUser,22'; Expected = "*Row 2: 'ScanUser' is not a valid user name*" }
            @{ Description = 'a port that is text'; Line = 'host01.example.test,scanuser,ssh'; Expected = "*Row 2: Port 'ssh' must be a whole number from 1 to 65535.*" }
            @{ Description = 'port 0'; Line = 'host01.example.test,scanuser,0'; Expected = "*Row 2: Port '0' must be a whole number from 1 to 65535.*" }
            @{ Description = 'port 65536'; Line = 'host01.example.test,scanuser,65536'; Expected = "*Row 2: Port '65536' must be a whole number from 1 to 65535.*" }
            @{ Description = 'a port with a decimal'; Line = 'host01.example.test,scanuser,22.5'; Expected = "*Row 2: Port '22.5' must be a whole number from 1 to 65535.*" }
            @{ Description = 'a negative port'; Line = 'host01.example.test,scanuser,-22'; Expected = "*Row 2: Port '-22' must be a whole number from 1 to 65535.*" }
        ) {
            $path = New-HostFile -Lines 'Address,User,Port', $Line

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike $Expected
        }

        It 'rejects a row with more values than columns, without showing the extra value' {
            $path = New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser,not-a-real-password'

            $message = Get-ImportError -Parameters @{ Path = $path }

            $message | Should -BeLike '*Row 2: the row has more values than the header has columns.*'
            $message | Should -Not -BeLike '*not-a-real-password*'
        }

        It 'reports every invalid row in one message, numbered as lines in the file' {
            $path = New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser', '', ',scanuser', 'host03.example.test,'

            $message = Get-ImportError -Parameters @{ Path = $path }

            $message | Should -BeLike '*Row 4: Address is empty.*'
            $message | Should -BeLike '*Row 5: User is empty.*'
        }

        It 'names the file in the message' {
            $path = New-HostFile -Lines 'Address,User', ',scanuser'

            Get-ImportError -Parameters @{ Path = $path } | Should -BeLike "*'$path'*"
        }
    }

    Context 'with invalid parameters' {
        It 'rejects an empty path' {
            { Invoke-ImportHostList -Parameters @{ Path = '' } } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects a path that is not a .csv file' {
            $path = New-HostFile -Lines 'Address,User' -Name 'hosts.txt'

            { Invoke-ImportHostList -Parameters @{ Path = $path } } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects default port <_>' -ForEach @(0, 65536) {
            $path = New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser'

            { Invoke-ImportHostList -Parameters @{ Path = $path; DefaultPort = $_ } } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects delimiter <_>' -ForEach @('|', 'tab') {
            $path = New-HostFile -Lines 'Address,User', 'host01.example.test,scanuser'

            { Invoke-ImportHostList -Parameters @{ Path = $path; Delimiter = $_ } } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
