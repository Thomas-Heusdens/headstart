<#
.SYNOPSIS
    Reads the CVEs and the fixed version for one installed package version from an OSV record.
.DESCRIPTION
    OSV has already said that the record affects the installed version: it returned the record
    ID for that version. This function reads what HeadStart needs from the record:

    - Cves: the CVE IDs the record is about, in the order of the record and each once. They come
      from the record ID itself, from aliases (the same vulnerability in other databases) and
      from upstream (the vulnerabilities an advisory such as a DLA or USN is about). Related IDs
      are other vulnerabilities and are not read. A record without a CVE gives an empty list.
    - FixedVersion: the lowest version that fixes the record and is newer than the installed
      version, from the fixed events of the ECOSYSTEM ranges of the entries for exactly this
      ecosystem and package name. Without such a version it is $null: no fix is known.

    Parts of the record that are not in the form of the OSV format are skipped, and so is a
    fixed version that is not a Debian version number. This only ever leaves a CVE or a fixed
    version out; the record itself always stays a result.

    Versions are compared with Compare-HeadStartDebianVersion, so only Debian and Ubuntu
    ecosystems are accepted.
.PARAMETER Record
    The OSV record, as a hashtable made from the JSON answer (Get-HeadStartOsvRecord). It must
    have a text ID.
.PARAMETER Ecosystem
    The OSV ecosystem of the installed package, such as Debian:12 or Ubuntu:24.04:LTS.
.PARAMETER Name
    The source package name, such as glibc.
.PARAMETER Version
    The installed source version, such as 2.36-9+deb12u14.
.EXAMPLE
    $record = (Get-HeadStartOsvRecord -Id 'DLA-4975-1' -ApiUrl 'https://api.osv.dev').Record
    ConvertFrom-HeadStartOsvRecord -Record $record -Ecosystem 'Debian:12' -Name 'glibc' -Version '2.36-9+deb12u14'

    Returns @{ Id = 'DLA-4975-1'; Cves = four CVE IDs; FixedVersion = '2.36-9+deb12u15' }.
#>
function ConvertFrom-HeadStartOsvRecord {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [ValidateScript({ $_['id'] -is [string] -and $_['id'].Length -gt 0 }, ErrorMessage = 'The OSV record has no ID: give the record as Get-HeadStartOsvRecord returns it.')]
        [hashtable]$Record,

        [Parameter(Mandatory)]
        [ValidatePattern('\A(?:Debian|Ubuntu):', ErrorMessage = "'{0}' is not a Debian or Ubuntu ecosystem: only their version numbers can be compared.")]
        [string]$Ecosystem,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Version
    )

    $id = $Record['id']

    # The CVE IDs: the record ID itself, then aliases, then upstream. Only text that is exactly
    # a CVE ID is taken, and each one once.
    $cves = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $candidates = [System.Collections.Generic.List[object]]::new()
    $candidates.Add($id)
    foreach ($field in 'aliases', 'upstream') {
        if ($Record[$field] -is [System.Collections.IList]) {
            $candidates.AddRange($Record[$field])
        }
    }
    foreach ($candidate in $candidates) {
        if ($candidate -is [string] -and $candidate -cmatch '\ACVE-[0-9]{4}-[0-9]{4,}\z' -and $seen.Add($candidate)) {
            $cves.Add($candidate)
        }
    }

    # The fixed version: walk the entries for exactly this ecosystem and package, their
    # ECOSYSTEM ranges and the fixed events in them, and keep the lowest version above the
    # installed one. Anything that is not a list or a dictionary where the format has one is
    # skipped.
    $fixedVersion = $null
    $entries = if ($Record['affected'] -is [System.Collections.IList]) { $Record['affected'] } else { @() }
    foreach ($entry in $entries) {
        if ($entry -isnot [System.Collections.IDictionary] -or $entry['package'] -isnot [System.Collections.IDictionary]) {
            continue
        }
        $package = $entry['package']
        if (-not ($package['ecosystem'] -is [string] -and $package['ecosystem'] -ceq $Ecosystem -and
                $package['name'] -is [string] -and $package['name'] -ceq $Name)) {
            continue
        }
        $ranges = if ($entry['ranges'] -is [System.Collections.IList]) { $entry['ranges'] } else { @() }
        foreach ($range in $ranges) {
            if ($range -isnot [System.Collections.IDictionary] -or $range['type'] -cne 'ECOSYSTEM' -or
                $range['events'] -isnot [System.Collections.IList]) {
                continue
            }
            foreach ($rangeEvent in $range['events']) {
                if ($rangeEvent -isnot [System.Collections.IDictionary] -or $rangeEvent['fixed'] -isnot [string]) {
                    continue
                }
                $candidate = $rangeEvent['fixed']
                try {
                    $isNewer = (Compare-HeadStartDebianVersion -ReferenceVersion $candidate -DifferenceVersion $Version) -gt 0
                    $isLowest = $true
                    if ($null -ne $fixedVersion) {
                        $isLowest = (Compare-HeadStartDebianVersion -ReferenceVersion $candidate -DifferenceVersion $fixedVersion) -lt 0
                    }
                } catch [System.Management.Automation.ParameterBindingException] {
                    # Not a Debian version number (the fixed one or the installed one): it
                    # cannot be compared, so it cannot be the fixed version.
                    Write-Verbose "OSV record '$id': the fixed version '$candidate' cannot be compared with '$Version'; it is skipped."
                    continue
                }
                if ($isNewer -and $isLowest) {
                    $fixedVersion = $candidate
                }
            }
        }
    }

    @{
        Id           = $id
        Cves         = [string[]]$cves.ToArray()
        FixedVersion = $fixedVersion
    }
}
