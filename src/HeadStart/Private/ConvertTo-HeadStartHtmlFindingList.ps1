<#
.SYNOPSIS
    Writes the findings of a run as one HTML table.
.DESCRIPTION
    Returns one <section> with a table: one row per finding, in the order they were given, with
    the fields of ConvertTo-HeadStartFindingRow. The CSV report has the same fields. The findings
    that were not assessed are in the table too, with the reason.

    A browser needs long to open a very large table. With more findings than MaxFindings, only
    the first ones are in the table, and a sentence above it says that it is not complete.

    ConvertTo-Html encodes the value of every cell, so text from outside HeadStart is shown as
    text. The column names are the field names of the row, which are fixed.
.PARAMETER Finding
    The HeadStart.Finding objects, the most urgent first. May be empty.
.PARAMETER MaxFindings
    The most rows in the table, 1 to 100000: the HtmlMaxFindings setting.
.EXAMPLE
    $html = ConvertTo-HeadStartHtmlFindingList -Finding $result.Findings -MaxFindings 10000

    Returns the list as text that starts with <section id="findings">.
#>
function ConvertTo-HeadStartHtmlFindingList {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSTypeName('HeadStart.Finding')]
        [object[]]$Finding,

        [Parameter(Mandatory)]
        [ValidateRange(1, 100000)]
        [int]$MaxFindings
    )

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('<section id="findings">')
    $lines.Add('<h2>All findings</h2>')
    if ($Finding.Count -gt 0) {
        $lines.Add('<p>One row per vulnerability per installed package. An empty field means that the value is not known. NotAssessed means that the package could not be checked, so it may have vulnerabilities.</p>')
        if ($Finding.Count -gt $MaxFindings) {
            $lines.Add("<p><strong>This table is not complete: it shows the $MaxFindings most urgent of $($Finding.Count) findings. The CSV report has all of them.</strong></p>")
        }
        # The table is wide, so it scrolls in its own box. tabindex lets the keyboard scroll it.
        $lines.Add('<div class="scroll" tabindex="0">')
        $lines.AddRange([string[]]@($Finding | Select-Object -First $MaxFindings | ConvertTo-HeadStartFindingRow | ConvertTo-Html -Fragment))
        $lines.Add('</div>')
    } else {
        $lines.Add('<p>There are no findings.</p>')
    }
    $lines.Add('</section>')

    # Always a line feed, also on Windows, so the text is the same on every computer.
    $lines -join "`n"
}
