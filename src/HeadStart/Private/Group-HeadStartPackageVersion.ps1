<#
.SYNOPSIS
    Groups packages into unique lookup keys: ecosystem, source package and source version.
.DESCRIPTION
    Vulnerability data lists Debian and Ubuntu packages by OSV ecosystem, source package name
    and source package version. The same source package version is often installed on many
    hosts, and several binary packages (libssl3, openssl) come from one source package. This
    function returns each combination once, so it is looked up once, however many hosts and
    binary packages share it.

    The result is one List of hashtables, each with Ecosystem, Name (source package), Version
    (source version) and Packages (the HeadStart.Package objects it covers, in input order, as
    references). The keys are sorted by ecosystem, name and version in ordinal order (character
    by character, upper case before lower case), so the same packages always give the same keys
    in the same order.
.PARAMETER Package
    The HeadStart.Package objects to group. Every package's host must have an OSV ecosystem,
    which a host gets when its check succeeds. May be empty.
.EXAMPLE
    $keys = Group-HeadStartPackageVersion -Package $collection.Packages
    $keys | ForEach-Object { '{0} {1} {2}: {3} package(s)' -f $_.Ecosystem, $_.Name, $_.Version, $_.Packages.Count }

    Groups the collected packages and shows each lookup key with the number of packages it covers.
#>
function Group-HeadStartPackageVersion {
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.List[hashtable]])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [ValidateScript({ -not [string]::IsNullOrEmpty($_.Host.Ecosystem) }, ErrorMessage = 'A package has no OSV ecosystem: its host was not checked successfully, so the package cannot be looked up.')]
        [PSTypeName('HeadStart.Package')]
        [object[]]$Package
    )

    # Ordinal comparison: the order depends only on the characters, not on the language settings
    # of the computer. A tab separates the three parts; names, versions and ecosystems never hold
    # one, and a tab sorts before every visible character, so 'libc' comes before 'libc-bin'.
    $groups = [System.Collections.Generic.SortedDictionary[string, hashtable]]::new([System.StringComparer]::Ordinal)

    foreach ($item in $Package) {
        $ecosystem = $item.Host.Ecosystem
        $id = $ecosystem, $item.SourceName, $item.SourceVersion -join "`t"

        # The indexer gives $null for a key that is not there yet. TryGetValue with [ref] does the
        # same, but is more than twice as slow in PowerShell (measured with 132,000 packages).
        $group = $groups[$id]
        if ($null -eq $group) {
            $group = @{
                Ecosystem = $ecosystem
                Name      = $item.SourceName
                Version   = $item.SourceVersion
                Packages  = [System.Collections.Generic.List[psobject]]::new()
            }
            $groups.Add($id, $group)
        }
        $group.Packages.Add($item)
    }

    Write-Verbose -Message ('{0} package(s) give {1} unique lookup key(s).' -f $Package.Count, $groups.Count)

    $keys = [System.Collections.Generic.List[hashtable]]::new($groups.Values)
    Write-Output -InputObject $keys -NoEnumerate
}
