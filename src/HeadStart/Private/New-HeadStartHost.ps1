<#
.SYNOPSIS
    Creates a HeadStart.Host object.
.DESCRIPTION
    Builds the standard object for one host: how to reach it (address, port, user), the result
    of the host check (status and reason) and its operating system (Os, OsVersion and the OSV
    ecosystem name). Every component creates hosts with this function, so every HeadStart.Host
    has the same fields in the same order.

    A host starts with status NotChecked. Every failure status needs a reason; NotChecked and
    Ready never have one. Fields that are not known yet stay $null, never a guessed value.
.PARAMETER Address
    Host name or IP address of the host.
.PARAMETER Port
    SSH port of the host, 1 to 65535.
.PARAMETER User
    User name for the SSH login.
.PARAMETER Status
    Result of the host check: NotChecked (default), Ready, NameNotResolved, PortUnreachable,
    LoginFailed, NotSupported or CollectFailed.
.PARAMETER Reason
    Why the host has a failure status. Required for every status except NotChecked and Ready,
    not allowed for those two.
.PARAMETER Os
    ID from /etc/os-release, for example debian or ubuntu.
.PARAMETER OsVersion
    VERSION_ID from /etc/os-release, for example 12 or 22.04.
.PARAMETER Ecosystem
    OSV ecosystem name of the release, for example Debian:12 or Ubuntu:22.04:LTS.
.EXAMPLE
    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'

    Creates a host that has not been checked yet.
.EXAMPLE
    New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser' -Status 'LoginFailed' -Reason 'Permission denied (publickey).'

    Creates a host whose SSH login failed, with the reason.
#>
function New-HeadStartHost {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only; changes no system state.')]
    [CmdletBinding()]
    [OutputType('HeadStart.Host')]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Address,

        [Parameter(Mandatory)]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$User,

        [ValidateSet('NotChecked', 'Ready', 'NameNotResolved', 'PortUnreachable', 'LoginFailed', 'NotSupported', 'CollectFailed')]
        [string]$Status = 'NotChecked',

        [ValidateNotNullOrEmpty()]
        [string]$Reason,

        [ValidateNotNullOrEmpty()]
        [string]$Os,

        [ValidateNotNullOrEmpty()]
        [string]$OsVersion,

        [ValidateNotNullOrEmpty()]
        [string]$Ecosystem
    )

    $hasReason = $PSBoundParameters.ContainsKey('Reason')
    $isFailure = $Status -notin @('NotChecked', 'Ready')
    if ($isFailure -and -not $hasReason) {
        throw "Host '$Address' has status '$Status', which needs a reason."
    }
    if (-not $isFailure -and $hasReason) {
        throw "Host '$Address' has status '$Status', which cannot have a reason."
    }

    $hostObject = [PSCustomObject]@{
        PSTypeName = 'HeadStart.Host'
        Address    = $Address
        Port       = $Port
        User       = $User
        Status     = $Status
        Reason     = $null
        Os         = $null
        OsVersion  = $null
        Ecosystem  = $null
    }

    # Optional fields: only the ones that were passed get a value; the rest stay $null.
    foreach ($name in @('Reason', 'Os', 'OsVersion', 'Ecosystem')) {
        if ($PSBoundParameters.ContainsKey($name)) {
            $hostObject.$name = $PSBoundParameters[$name]
        }
    }

    $hostObject
}
