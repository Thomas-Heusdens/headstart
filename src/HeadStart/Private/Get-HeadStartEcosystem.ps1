<#
.SYNOPSIS
    Returns the OSV ecosystem name of a host from the fields of its os-release file.
.DESCRIPTION
    OSV only returns vulnerabilities for the exact ecosystem name, and a wrong name gives an
    empty result instead of an error. So the name is built with strict rules, and any other
    system is refused:

    - ID debian with a whole number as VERSION_ID gives Debian:<number>, such as Debian:12.
    - ID ubuntu with a VERSION_ID such as 22.04 gives Ubuntu:<version>, with :LTS added when
      VERSION holds the word LTS, such as Ubuntu:22.04:LTS.

    Anything else, such as Debian testing (no VERSION_ID) or a system that is only like Debian
    (ID kali, ID_LIKE debian), gives the error HeadStartOsNotSupported with the reason, and
    nothing is returned. The error does not stop the caller by itself: the caller chooses with
    -ErrorAction. Values from the host are only repeated in the reason when they have the form
    an os-release ID must have.
.PARAMETER OsRelease
    The fields of the os-release file, as ConvertFrom-HeadStartOsRelease returns them.
.EXAMPLE
    Get-HeadStartEcosystem -OsRelease @{ ID = 'ubuntu'; VERSION_ID = '22.04'; VERSION = '22.04.5 LTS (Jammy Jellyfish)' }

    Returns 'Ubuntu:22.04:LTS'.
.EXAMPLE
    Get-HeadStartEcosystem -OsRelease @{ ID = 'kali'; ID_LIKE = 'debian' } -ErrorAction Stop

    Throws "Operating system 'kali' (like debian) is not supported. HeadStart scans Debian and
    Ubuntu only."
#>
function Get-HeadStartEcosystem {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [hashtable]$OsRelease
    )

    $id = $OsRelease['ID']
    $versionId = $OsRelease['VERSION_ID']
    $version = $OsRelease['VERSION']
    $idLike = $OsRelease['ID_LIKE']

    $onlyDebianAndUbuntu = 'HeadStart scans Debian and Ubuntu only.'
    $ecosystem = $null
    $reason = $null

    # Every comparison uses -c (case-sensitive): os-release IDs are lower case.
    if ([string]::IsNullOrEmpty($id)) {
        $reason = "The os-release file has no ID, so the operating system is unknown. $onlyDebianAndUbuntu"
    } elseif ($id -ceq 'debian') {
        if ($versionId -cmatch '\A[0-9]+\z') {
            $ecosystem = "Debian:$versionId"
        } else {
            $reason = 'Debian without a release number in VERSION_ID (testing or unstable) is not supported: vulnerability data exists only per numbered release.'
        }
    } elseif ($id -ceq 'ubuntu') {
        if ($versionId -cmatch '\A[0-9]{2}\.[0-9]{2}\z') {
            $ecosystem = "Ubuntu:$versionId"
            # \b: LTS as a word of its own, not inside another word.
            if ($version -cmatch '\bLTS\b') {
                $ecosystem += ':LTS'
            }
        } else {
            $reason = 'Ubuntu without a release number such as 22.04 in VERSION_ID is not supported: vulnerability data exists only per release.'
        }
    } elseif ($id -cmatch '\A[0-9a-z._-]+\z') {
        # Only repeat ID_LIKE when it is a list of valid IDs separated by single spaces.
        $like = ''
        if ($idLike -cmatch '\A[0-9a-z._-]+( [0-9a-z._-]+)*\z') {
            $like = " (like $idLike)"
        }
        $reason = "Operating system '$id'$like is not supported. $onlyDebianAndUbuntu"
    } else {
        $reason = "The os-release file has an ID that is not valid. $onlyDebianAndUbuntu"
    }

    if ($null -ne $reason) {
        $notSupported = @{
            Message      = $reason
            ErrorId      = 'HeadStartOsNotSupported'
            Category     = 'NotImplemented'
            TargetObject = $OsRelease
        }
        Write-Error @notSupported
        return
    }

    $ecosystem
}
