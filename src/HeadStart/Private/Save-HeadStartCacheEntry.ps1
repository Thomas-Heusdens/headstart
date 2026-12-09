<#
.SYNOPSIS
    Saves one answer of a data source in its cache file.
.DESCRIPTION
    Writes a JSON file with two fields: RetrievedAt, the moment the answer arrived as an ISO 8601
    UTC time, and Content, the answer exactly as it arrived. Request headers are never saved.

    The file is first written under a temporary name in the same folder and then renamed to its
    real name, replacing an earlier answer. A run that stops while the file is being written
    therefore never leaves a half-written cache file under the real name: the earlier answer
    stays as it was. Missing folders are created.

    A cache file that cannot be written is not a reason to stop the run: the function writes the
    error HeadStartCacheWriteFailed, removes its temporary file and returns. The answer itself is
    never part of the error.
.PARAMETER Path
    The full path of the cache file, as Get-HeadStartCacheFile returns it. Must end in .json.
.PARAMETER Content
    The answer of the data source as text. May be empty.
.PARAMETER RetrievedAt
    The moment the answer arrived. Defaults to now; a local time is saved as UTC.
.EXAMPLE
    Save-HeadStartCacheEntry -Path $file -Content $body

    Saves $body in $file with the current time.
#>
function Save-HeadStartCacheEntry {
    [CmdletBinding()]
    [OutputType([void])]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ [System.IO.Path]::IsPathFullyQualified($_) -and $_.EndsWith('.json', [System.StringComparison]::OrdinalIgnoreCase) }, ErrorMessage = "'{0}' is not the full path of a .json file.")]
        [string]$Path,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Content,

        [Parameter()]
        [ValidateNotNull()]
        [datetime]$RetrievedAt = (Get-Date -AsUTC)
    )

    $entry = [ordered]@{
        RetrievedAt = $RetrievedAt.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        Content     = $Content
    }
    $json = ConvertTo-Json -InputObject $entry -Compress

    $folder = [System.IO.Path]::GetDirectoryName($Path)
    # A unique temporary name, so two runs that save the same answer never share it.
    $temporaryFile = Join-Path -Path $folder -ChildPath ('{0}.{1}.tmp' -f [System.IO.Path]::GetFileName($Path), [guid]::NewGuid().ToString('N'))

    try {
        $null = [System.IO.Directory]::CreateDirectory($folder)
        [System.IO.File]::WriteAllText($temporaryFile, $json, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($temporaryFile, $Path, $true)
        Write-Verbose "Saved the answer in cache file '$Path'."
    } catch {
        if (Test-Path -LiteralPath $temporaryFile -PathType Leaf) {
            Remove-Item -LiteralPath $temporaryFile -Force -ErrorAction SilentlyContinue
        }
        $errorRecord = @{
            Message      = "HeadStart could not save the answer in cache file '$Path': $($_.Exception.InnerException.Message ?? $_.Exception.Message) Check that CachePath is a folder you may write to. The run goes on without saving this answer."
            ErrorId      = 'HeadStartCacheWriteFailed'
            Category     = 'WriteError'
            TargetObject = $Path
        }
        Write-Error @errorRecord
    }
}
