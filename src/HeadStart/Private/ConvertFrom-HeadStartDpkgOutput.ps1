<#
.SYNOPSIS
    Reads the package list of dpkg-query into one hashtable per installed package.
.DESCRIPTION
    Reads the lines that this dpkg-query command writes, one package per line, with the fields
    separated by tabs:

        dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n'

    For every package whose files can be on disk, the result is a hashtable with Name, Version,
    SourceName and SourceVersion: the parameter names of New-HeadStartPackage, so a collector can
    pass it on with splatting. A package that was removed (only its configuration files are left,
    status rc) or that is not installed is skipped. A package in a broken or unfinished state,
    such as half-installed or unpacked, is kept: its files can be on disk, so it can be vulnerable.

    A package that dpkg lists once per architecture (libc6 for amd64 and i386) is returned once.
    Empty lines are skipped.

    Every value comes from the host, so it is checked: the status must be a dpkg status, the
    names must follow the Debian rules for package names and the versions the Debian rules for
    version numbers. A line that does not pass gets error HeadStartDpkgLineInvalid with its line
    number, the reason and the line itself (one line, at most 200 characters, without control
    characters); the other lines are still read. The caller decides with -ErrorAction what an
    invalid line means.
.PARAMETER Content
    The output lines of dpkg-query, for example from Invoke-HeadStartSsh. May be empty.
.EXAMPLE
    ConvertFrom-HeadStartDpkgOutput -Content "ii `topenssh-server`t1:9.2p1-2+deb12u10`topenssh`t1:9.2p1-2+deb12u10"

    Returns @{ Name = 'openssh-server'; Version = '1:9.2p1-2+deb12u10'; SourceName = 'openssh'; SourceVersion = '1:9.2p1-2+deb12u10' }.
#>
function ConvertFrom-HeadStartDpkgOutput {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$Content
    )

    # Status: desired action, package state, error flag (dpkg-query, --list). State n is not
    # installed and c is only configuration files left: no files of the package on disk.
    $statusPattern = '\A[uihrp][ncHUFWti][ R]\z'
    $notOnDisk = @('n', 'c')
    # Package names: lower case letters, digits, + - . ; at least two characters, starting with a
    # letter or a digit. Versions: [epoch:]upstream_version[-debian_revision], where the epoch is
    # a number and the rest letters, digits and . + ~ - (Debian Policy, control fields).
    $namePattern = '\A[a-z0-9][a-z0-9+.-]+\z'
    $versionPattern = '\A(?:[0-9]+:)?[A-Za-z0-9.+~-]+\z'
    $fieldCount = 5
    $maxLineLength = 200

    # Name and version of every package returned, to return a package listed twice only once.
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    for ($index = 0; $index -lt $Content.Count; $index++) {
        $line = $Content[$index]
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }

        $fields = $line.Split("`t")
        $status = $fields[0]
        $reason = $null
        if ($fields.Count -ne $fieldCount) {
            $reason = "expected $fieldCount fields separated by tabs, found $($fields.Count)"
        } elseif ($status -cnotmatch $statusPattern) {
            $reason = 'the status is not a dpkg status'
        } elseif ($fields[1] -cnotmatch $namePattern) {
            $reason = 'the package name is not valid'
        } elseif ($fields[2] -cnotmatch $versionPattern) {
            $reason = 'the version is not valid'
        } elseif ($fields[3] -cnotmatch $namePattern) {
            $reason = 'the source package name is not valid'
        } elseif ($fields[4] -cnotmatch $versionPattern) {
            $reason = 'the source version is not valid'
        }

        if ($null -ne $reason) {
            # The line comes from the host: shown as one short line without control characters.
            $shown = (($line -replace '\p{Cc}', ' ') -replace '\s{2,}', ' ').Trim()
            if ($shown.Length -gt $maxLineLength) {
                $shown = $shown.Substring(0, $maxLineLength) + '...'
            }
            $lineError = @{
                Message      = "Line $($index + 1) of the dpkg-query output is not a package line: $reason. Line: $shown"
                ErrorId      = 'HeadStartDpkgLineInvalid'
                Category     = 'InvalidData'
                TargetObject = $index + 1
            }
            Write-Error @lineError
            continue
        }

        if ($status[1].ToString() -cin $notOnDisk) {
            continue
        }

        # The same name and version again: the same package for another architecture.
        if (-not $seen.Add("$($fields[1])`t$($fields[2])")) {
            continue
        }

        @{
            Name          = $fields[1]
            Version       = $fields[2]
            SourceName    = $fields[3]
            SourceVersion = $fields[4]
        }
    }
}
