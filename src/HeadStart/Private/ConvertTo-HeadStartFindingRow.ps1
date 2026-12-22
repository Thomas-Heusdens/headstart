<#
.SYNOPSIS
    Turns a finding into one row of text fields, for a table or a file.
.DESCRIPTION
    A HeadStart.Finding holds its package, and the package holds its host. This function puts the
    fields a reader needs next to each other in one flat object. It is the only place that decides
    which fields are shown, in which order and in which form.

    Every field is text. Numbers have one decimal and always a point, whatever the language
    settings of the computer. A value that is not known is an empty text, never 0. The user name of
    the SSH login is left out. FixedVersion is a version of the source package, so it belongs next
    to SourceVersion.

    Line breaks in the explanation are replaced by a space, so a row stays one line. Nothing is
    escaped: the caller does that for its own format, such as HTML.
.PARAMETER Finding
    The HeadStart.Finding object. Accepts input from the pipeline.
.EXAMPLE
    $ranking | ConvertTo-HeadStartFindingRow | Select-Object -First 5 -Property Score, Host, Package, Cve

    Shows the five findings to look at first, with their host.
#>
function ConvertTo-HeadStartFindingRow {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Finding')]
        [PSCustomObject]$Finding
    )

    begin {
        $invariant = [cultureinfo]::InvariantCulture
    }

    process {
        $package = $Finding.Package
        $targetHost = $package.Host

        # [string] turns $null into an empty text.
        [PSCustomObject]@{
            Score         = if ($null -ne $Finding.Score) { $Finding.Score.ToString('0.0', $invariant) } else { '' }
            Status        = [string]$Finding.Status
            Host          = [string]$targetHost.Address
            Port          = $targetHost.Port.ToString($invariant)
            Ecosystem     = [string]$targetHost.Ecosystem
            Package       = [string]$package.Name
            Version       = [string]$package.Version
            SourcePackage = [string]$package.SourceName
            SourceVersion = [string]$package.SourceVersion
            Cve           = [string]$Finding.Cve
            OsvIds        = $Finding.OsvIds -join ' '
            FixedVersion  = [string]$Finding.FixedVersion
            Cvss          = if ($null -ne $Finding.Cvss) { $Finding.Cvss.ToString('0.0', $invariant) } else { '' }
            CvssVersion   = [string]$Finding.CvssVersion
            OnKev         = [string]$Finding.OnKev
            Running       = [string]$package.Running
            Explanation   = [string]$Finding.Explanation -replace '\s*[\r\n]+\s*', ' '
        }
    }
}
