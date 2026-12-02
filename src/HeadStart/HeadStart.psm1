# Root module of HeadStart: loads every function file from Private/ and Public/,
# then exports only the functions from Public/.

$publicFunctions = [System.Collections.Generic.List[string]]::new()

foreach ($folderName in @('Private', 'Public')) {
    $folder = Join-Path -Path $PSScriptRoot -ChildPath $folderName
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
        continue
    }

    foreach ($file in Get-ChildItem -LiteralPath $folder -Filter '*.ps1' -File) {
        try {
            . $file.FullName
        } catch {
            throw "HeadStart could not load '$($file.FullName)': $($_.Exception.Message)"
        }

        if ($folderName -eq 'Public') {
            $publicFunctions.Add($file.BaseName)
        }
    }
}

Export-ModuleMember -Function $publicFunctions.ToArray()
