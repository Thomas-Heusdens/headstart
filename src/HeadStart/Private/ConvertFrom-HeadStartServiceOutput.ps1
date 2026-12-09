<#
.SYNOPSIS
    Reads the list of running services into the names of the packages that run them.
.DESCRIPTION
    Reads a list of the running services of a host. On a host with systemd, the list has one
    line per running service, with three fields separated by tabs: the service name, the program that the service starts (empty when the service has
    none) and the packages that own that program (empty when the program belongs to no package,
    otherwise one or more names separated by ', ', each with an optional architecture such as
    ':amd64'). On a host without systemd, the list is only the line HEADSTART-NO-SYSTEMD.

    The result is one hashtable:
    - SystemdFound: $true when systemd answered, $false on a host without systemd.
    - RunningPackages: the package names, without architecture, sorted and each once.

    A service without a program, or whose program belongs to no package, adds no package; it
    gets a verbose message.

    Every value comes from the host, so it is checked: the service name must follow the systemd
    rules for unit names and end in .service, the program must be an absolute path, and the
    package names must follow the Debian rules for package names. A line that does not pass gets
    error HeadStartServiceLineInvalid with its line number, the reason and the line itself (one
    line, at most 200 characters, without control characters); the other lines are still read.

    An empty output gets error HeadStartServiceOutputEmpty and no result: a host with systemd
    always runs services, so the list cannot be trusted. The caller decides with -ErrorAction
    what an invalid line or an empty output means.
.PARAMETER Content
    The lines of the service list. May be empty.
.EXAMPLE
    ConvertFrom-HeadStartServiceOutput -Content "ssh.service`t/usr/sbin/sshd`topenssh-server"

    Returns @{ SystemdFound = $true; RunningPackages = @('openssh-server') }.
#>
function ConvertFrom-HeadStartServiceOutput {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$Content
    )

    # The only line of the service list on a host without systemd.
    $noSystemdMarker = 'HEADSTART-NO-SYSTEMD'
    # Unit names: ASCII letters, digits, : - _ . \ and @ (template instances), at most 255
    # characters with the suffix (systemd.unit). Only services are listed.
    $unitPattern = '\A[A-Za-z0-9:_.\\@-]+\.service\z'
    $maxUnitLength = 255
    $programPattern = '\A/[^\s\p{Cc}]+\z'
    # A package name (Debian Policy, control fields), with an optional architecture from dpkg.
    $ownerPattern = '\A([a-z0-9][a-z0-9+.-]+)(?::[a-z0-9-]+)?\z'
    $ownerSeparator = ', '
    $fieldCount = 3
    $maxLineLength = 200

    $nonEmptyLines = @($Content | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($nonEmptyLines.Count -eq 0) {
        $emptyError = @{
            Message  = 'The service list is empty, but a host with systemd always runs services, so whether its packages are in use is unknown.'
            ErrorId  = 'HeadStartServiceOutputEmpty'
            Category = 'InvalidData'
        }
        Write-Error @emptyError
        return
    }

    if ($nonEmptyLines.Count -eq 1 -and $nonEmptyLines[0] -ceq $noSystemdMarker) {
        return @{
            SystemdFound    = $false
            RunningPackages = [string[]]@()
        }
    }

    # Sorted, each name once, compared exactly as dpkg does.
    $packages = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)

    for ($index = 0; $index -lt $Content.Count; $index++) {
        $line = $Content[$index]
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }

        $fields = $line.Split("`t")
        $owners = [System.Collections.Generic.List[string]]::new()
        $reason = $null
        if ($fields.Count -ne $fieldCount) {
            $reason = "expected $fieldCount fields separated by tabs, found $($fields.Count)"
        } else {
            $unit, $program, $ownerField = $fields
            if ($unit.Length -gt $maxUnitLength -or $unit -cnotmatch $unitPattern) {
                $reason = 'the service name is not valid'
            } elseif ($program -ne '' -and $program -cnotmatch $programPattern) {
                $reason = 'the program is not an absolute path'
            } elseif ($ownerField -ne '') {
                if ($program -eq '') {
                    $reason = 'a package is given without a program'
                }
                foreach ($owner in $ownerField.Split([string[]]@($ownerSeparator), [System.StringSplitOptions]::None)) {
                    if ($owner -cmatch $ownerPattern) {
                        $owners.Add($Matches[1])
                    } else {
                        $reason = 'the package name is not valid'
                    }
                }
            }
        }

        if ($null -ne $reason) {
            # The line comes from the host: shown as one short line without control characters.
            $shown = (($line -replace '\p{Cc}', ' ') -replace '\s{2,}', ' ').Trim()
            if ($shown.Length -gt $maxLineLength) {
                $shown = $shown.Substring(0, $maxLineLength) + '...'
            }
            $lineError = @{
                Message      = "Line $($index + 1) of the service list is not a service line: $reason. Line: $shown"
                ErrorId      = 'HeadStartServiceLineInvalid'
                Category     = 'InvalidData'
                TargetObject = $index + 1
            }
            Write-Error @lineError
            continue
        }

        if ($program -eq '') {
            Write-Verbose "Service $unit has no program, so it adds no package."
        } elseif ($owners.Count -eq 0) {
            Write-Verbose "Service $unit runs $program, which belongs to no package."
        }
        foreach ($owner in $owners) {
            [void]$packages.Add($owner)
        }
    }

    @{
        SystemdFound    = $true
        RunningPackages = [string[]]@($packages)
    }
}
