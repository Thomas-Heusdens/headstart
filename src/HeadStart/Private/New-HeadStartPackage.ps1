<#
.SYNOPSIS
    Creates a HeadStart.Package object.
.DESCRIPTION
    Builds the standard object for one installed package on one host: the binary package as the
    administrator sees it (name and version), the source package it was built from (the name
    and version that vulnerability data uses) and whether the package provides a running
    service. Every collector creates packages with this function, so the rest of HeadStart does
    not need to know which operating system a package comes from.

    The package keeps a reference to its HeadStart.Host object, not a copy. Running is Unknown
    unless the collector knows better; unknown is never treated as not running.
.PARAMETER TargetHost
    The HeadStart.Host object the package is installed on. Named TargetHost because $Host is a
    built-in PowerShell variable; the field on the object is called Host.
.PARAMETER Name
    Binary package name without the architecture suffix, for example libssl3 (not libssl3:amd64).
.PARAMETER Version
    Version of the binary package, for example 3.0.13-0ubuntu3.16.
.PARAMETER SourceName
    Name of the source package the binary package was built from, for example openssl.
.PARAMETER SourceVersion
    Version of the source package, for example 3.0.13-0ubuntu3.16.
.PARAMETER Running
    Whether the package provides a running service: Yes, No or Unknown (default).
.EXAMPLE
    $targetHost = New-HeadStartHost -Address 'host01.example.test' -Port 22 -User 'scanuser'
    New-HeadStartPackage -TargetHost $targetHost -Name 'libssl3' -Version '3.0.13-0ubuntu3.16' -SourceName 'openssl' -SourceVersion '3.0.13-0ubuntu3.16'

    Creates the package libssl3, built from the source package openssl, with Running Unknown.
#>
function New-HeadStartPackage {
    # Adapted from [R1], see docs/REFERENCES.md
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only; changes no system state.')]
    [CmdletBinding()]
    [OutputType('HeadStart.Package')]
    param (
        [Parameter(Mandatory)]
        [PSTypeName('HeadStart.Host')]
        [PSCustomObject]$TargetHost,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [ValidatePattern('^[^:\s]+$')]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Version,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SourceName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SourceVersion,

        [ValidateSet('Yes', 'No', 'Unknown')]
        [string]$Running = 'Unknown'
    )

    [PSCustomObject]@{
        PSTypeName    = 'HeadStart.Package'
        Host          = $TargetHost
        Name          = $Name
        Version       = $Version
        SourceName    = $SourceName
        SourceVersion = $SourceVersion
        Running       = $Running
    }
}
