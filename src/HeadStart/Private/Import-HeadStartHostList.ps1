<#
.SYNOPSIS
    Reads the CSV file with the hosts to scan and returns them as HeadStart.Host objects.
.DESCRIPTION
    The file has a header line and one host per line. The columns are Address and User
    (required) and Port (optional; an empty or missing port gets DefaultPort). Column names
    ignore case and may be in any order; spaces around values are removed; blank lines are
    skipped. Any other column is refused, so a password column can never be read.

    The run must not start with a wrong host list, so the function throws when the file is
    missing or empty, the header is invalid, or the file has no hosts. Every row is checked
    before anything is returned, and all invalid rows are reported together in one error, each
    with its row number (the line number in the file, the header being row 1). The address and
    user name rules are those of New-HeadStartHost.

    A row that repeats an earlier row (same address, ignoring case, same port and same user)
    is skipped with a warning. The same address and port with another user is an error,
    because it is not clear which one is meant.
.PARAMETER Path
    Path of the host list, a .csv file.
.PARAMETER DefaultPort
    SSH port for a row with an empty Port cell, or for every row when there is no Port column.
    1 to 65535.
.PARAMETER Delimiter
    The character between the values: ',' (default) or ';' (as saved by Excel with some
    regional settings).
.EXAMPLE
    Import-HeadStartHostList -Path 'hosts.local.csv' -DefaultPort 22

    Returns a List with one HeadStart.Host per host in the file, with status NotChecked.
.EXAMPLE
    Import-HeadStartHostList -Path 'hosts.local.csv' -DefaultPort 22 -Delimiter ';'

    Reads a host list separated by semicolons.
#>
function Import-HeadStartHostList {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[PSCustomObject]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('\.csv$')]
        [string]$Path,

        [Parameter(Mandatory)]
        [ValidateRange(1, 65535)]
        [int]$DefaultPort,

        [ValidateSet(',', ';')]
        [string]$Delimiter = ','
    )

    $requiredColumns = @('Address', 'User')
    $knownColumns = @('Address', 'User', 'Port')
    # Column names that suggest a password, key or token.
    $secretColumnPattern = 'pass|pwd|secret|token|key|credential|wachtwoord'

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Host list '$Path' does not exist. Pass the path of a CSV file with the columns Address, User and, optionally, Port."
    }

    try {
        $lines = @(Get-Content -LiteralPath $Path -Encoding utf8 -ErrorAction Stop)
    } catch {
        throw "Host list '$Path' could not be read: $($_.Exception.Message)"
    }

    if ($lines.Count -eq 0 -or [string]::IsNullOrWhiteSpace($lines[0])) {
        throw "Host list '$Path' is empty. Its first line must be the header, for example: Address,User,Port"
    }

    # The header line is read as a data line under temporary names, so ConvertFrom-Csv applies
    # the CSV rules (quotes, delimiter) and the real column names come back as the values.
    $temporaryNames = 1..($lines[0].Split($Delimiter).Count) | ForEach-Object { "Field$_" }
    $headerRow = ConvertFrom-Csv -InputObject $lines[0] -Delimiter $Delimiter -Header $temporaryNames
    $columns = @($headerRow.PSObject.Properties.Value | ForEach-Object { "$_".Trim() })

    $otherDelimiter = if ($Delimiter -eq ',') { ';' } else { ',' }
    if ($columns.Count -eq 1 -and $columns[0].Contains($otherDelimiter)) {
        throw "The header of host list '$Path' has only one column; the file looks separated by '$otherDelimiter'. Use -Delimiter '$otherDelimiter'."
    }

    $headerProblems = [System.Collections.Generic.List[string]]::new()
    $seenColumns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    for ($index = 0; $index -lt $columns.Count; $index++) {
        $column = $columns[$index]
        if ($column -eq '') {
            $headerProblems.Add("Column $($index + 1) in the header has no name.")
        } elseif (-not $seenColumns.Add($column)) {
            $headerProblems.Add("Column '$column' appears more than once.")
        } elseif ($column -notin $knownColumns) {
            $problem = "'$column' is not a known column. Known columns: $($knownColumns -join ', ')."
            if ($column -match $secretColumnPattern) {
                $problem += ' Never put passwords or keys in the host list: HeadStart logs in with SSH keys only.'
            }
            $headerProblems.Add($problem)
        }
    }
    foreach ($column in $requiredColumns) {
        if ($column -notin $columns) {
            $headerProblems.Add("The required column '$column' is missing.")
        }
    }
    if ($headerProblems.Count -gt 0) {
        throw "The header of host list '$Path' is invalid. Fix these columns:`n- $($headerProblems -join "`n- ")"
    }

    # One extra name catches a row with more values than the header has columns; without it,
    # ConvertFrom-Csv drops those values silently.
    $extraName = '_ExtraValues'
    $rowHeader = @($columns) + $extraName

    $hostList = [System.Collections.Generic.List[PSCustomObject]]::new()
    $rowProblems = [System.Collections.Generic.List[string]]::new()
    # Address and port of every host so far, with its row and user; addresses ignore case.
    $firstRows = [System.Collections.Generic.Dictionary[string, hashtable]]::new([System.StringComparer]::OrdinalIgnoreCase)

    # Each line is read on its own, so the row number is always the line number in the file.
    for ($index = 1; $index -lt $lines.Count; $index++) {
        $rowNumber = $index + 1
        if ([string]::IsNullOrWhiteSpace($lines[$index])) {
            continue
        }

        $row = ConvertFrom-Csv -InputObject $lines[$index] -Delimiter $Delimiter -Header $rowHeader
        if (-not [string]::IsNullOrWhiteSpace($row.$extraName)) {
            # The values are not shown: an unnamed value could be a password.
            $rowProblems.Add("Row ${rowNumber}: the row has more values than the header has columns.")
            continue
        }

        # "$(...)" turns a missing value ($null) into an empty string.
        $address = "$($row.Address)".Trim()
        $user = "$($row.User)".Trim()
        $portText = "$($row.Port)".Trim()

        $problemCount = $rowProblems.Count
        if ($address -eq '') {
            $rowProblems.Add("Row ${rowNumber}: Address is empty.")
        }
        if ($user -eq '') {
            $rowProblems.Add("Row ${rowNumber}: User is empty.")
        }
        $port = $DefaultPort
        if ($portText -ne '') {
            # Digits only, so '+22', '-22' and '22.5' are refused instead of converted.
            if ($portText -match '\A[0-9]{1,5}\z' -and [int]$portText -ge 1 -and [int]$portText -le 65535) {
                $port = [int]$portText
            } else {
                $rowProblems.Add("Row ${rowNumber}: Port '$portText' must be a whole number from 1 to 65535.")
            }
        }
        if ($rowProblems.Count -gt $problemCount) {
            continue
        }

        try {
            $hostObject = New-HeadStartHost -Address $address -Port $port -User $user
        } catch [System.Management.Automation.ParameterBindingException] {
            # The inner exception holds the message of New-HeadStartHost's own check, without
            # PowerShell's "Cannot validate argument on parameter" in front of it.
            $rowProblems.Add("Row ${rowNumber}: $($_.Exception.InnerException.Message)")
            continue
        }

        $key = "$address|$port"
        $firstRow = $null
        if ($firstRows.TryGetValue($key, [ref]$firstRow)) {
            if ($firstRow.User -ceq $user) {
                Write-Warning -Message "Row $rowNumber of host list '$Path' repeats row $($firstRow.Row) ($address, port $port, user $user) and is skipped."
            } else {
                $rowProblems.Add("Row ${rowNumber}: has the same address and port as row $($firstRow.Row) ($address, port $port) but another user; keep one of the two rows.")
            }
            continue
        }

        $firstRows[$key] = @{ Row = $rowNumber; User = $user }
        $hostList.Add($hostObject)
    }

    if ($rowProblems.Count -gt 0) {
        throw "Host list '$Path' has invalid rows. Fix these rows:`n- $($rowProblems -join "`n- ")"
    }
    if ($hostList.Count -eq 0) {
        throw "Host list '$Path' has no hosts. Add one line per host below the header."
    }

    # -NoEnumerate returns the List itself; otherwise PowerShell would send the hosts one by one
    # and the caller would get an array.
    Write-Output -InputObject $hostList -NoEnumerate
}
