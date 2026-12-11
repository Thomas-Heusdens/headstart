<#
.SYNOPSIS
    Compares two Debian version numbers by the rules of Debian Policy.
.DESCRIPTION
    Returns -1 when ReferenceVersion is older than DifferenceVersion, 0 when they are the same
    version, and 1 when ReferenceVersion is newer. Debian and Ubuntu packages, and the OSV
    records about them, use these version numbers; a plain text or number comparison would put
    1.10 before 1.9 and 1.0~rc1 after 1.0.

    A version is [epoch:]upstream_version[-debian_revision]:
    - The epoch is compared first, as a number; without an epoch it is 0.
    - Then the upstream version, and then the revision: the part after the last hyphen. Without
      a hyphen the revision is 0.
    - Both are compared from left to right, in turns: first the part without digits, character
      by character, where a tilde (~) comes before everything, even the end, and letters come
      before all other characters; then the part with digits, as a number, where an empty part
      is 0 and leading zeros do not count.

    Numbers are compared as text without their leading zeros (first the length, then the
    digits), so a number of any length is compared correctly.
.PARAMETER ReferenceVersion
    The first version, such as 2.36-9+deb12u4: an optional epoch of digits and a colon, then
    letters, digits, '.', '+', '~' and '-', not starting or ending with a hyphen.
.PARAMETER DifferenceVersion
    The second version, in the same form.
.EXAMPLE
    Compare-HeadStartDebianVersion -ReferenceVersion '2.36-9' -DifferenceVersion '2.36-9+deb12u4'

    Returns -1: 2.36-9 is older than the security update 2.36-9+deb12u4.
.EXAMPLE
    Compare-HeadStartDebianVersion -ReferenceVersion '1:1.0' -DifferenceVersion '2.0'

    Returns 1: the epoch 1 makes 1:1.0 newer than 2.0 (epoch 0).
#>
function Compare-HeadStartDebianVersion {
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('\A(?:[0-9]+:)?[A-Za-z0-9.+~](?:[A-Za-z0-9.+~-]*[A-Za-z0-9.+~])?\z', ErrorMessage = "'{0}' is not a Debian version number: use an optional epoch (digits and a colon), then letters, digits, '.', '+', '~' and '-', not starting or ending with a hyphen.")]
        [string]$ReferenceVersion,

        [Parameter(Mandatory)]
        [ValidatePattern('\A(?:[0-9]+:)?[A-Za-z0-9.+~](?:[A-Za-z0-9.+~-]*[A-Za-z0-9.+~])?\z', ErrorMessage = "'{0}' is not a Debian version number: use an optional epoch (digits and a colon), then letters, digits, '.', '+', '~' and '-', not starting or ending with a hyphen.")]
        [string]$DifferenceVersion
    )

    # Splits a version into epoch, upstream version and revision, with the defaults of Debian
    # Policy: epoch 0 and revision 0 when they are missing.
    $split = {
        param([string]$Version)
        $epoch = '0'
        $colon = $Version.IndexOf(':')
        if ($colon -ge 0) {
            $epoch = $Version.Substring(0, $colon)
            $Version = $Version.Substring($colon + 1)
        }
        $revision = '0'
        $hyphen = $Version.LastIndexOf('-')
        if ($hyphen -ge 0) {
            $revision = $Version.Substring($hyphen + 1)
            $Version = $Version.Substring(0, $hyphen)
        }
        , @($epoch, $Version, $revision)
    }

    # The sort value of one character of a part without digits: a tilde before the end of the
    # part (0), letters by their ASCII value, every other character after all letters.
    $weightOf = {
        param([string]$Text, [int]$Index)
        if ($Index -ge $Text.Length) {
            return 0
        }
        $character = $Text[$Index]
        if ($character -eq [char]'~') {
            return -1
        }
        if ([char]::IsAsciiLetter($character)) {
            return [int]$character
        }
        [int]$character + 256
    }

    # Adapted from [R51], see docs/REFERENCES.md
    $compareParts = {
        param([string]$Left, [string]$Right)
        $l = 0
        $r = 0
        while ($l -lt $Left.Length -or $r -lt $Right.Length) {
            # The part without digits, character by character.
            $leftStart = $l
            while ($l -lt $Left.Length -and -not [char]::IsAsciiDigit($Left[$l])) {
                $l++
            }
            $rightStart = $r
            while ($r -lt $Right.Length -and -not [char]::IsAsciiDigit($Right[$r])) {
                $r++
            }
            $leftText = $Left.Substring($leftStart, $l - $leftStart)
            $rightText = $Right.Substring($rightStart, $r - $rightStart)
            $length = [Math]::Max($leftText.Length, $rightText.Length)
            for ($index = 0; $index -lt $length; $index++) {
                $difference = (& $weightOf $leftText $index) - (& $weightOf $rightText $index)
                if ($difference -ne 0) {
                    return [Math]::Sign($difference)
                }
            }

            # The part with digits, as a number: without leading zeros, a longer number is
            # larger, and numbers of the same length compare digit by digit. Empty is 0.
            $leftStart = $l
            while ($l -lt $Left.Length -and [char]::IsAsciiDigit($Left[$l])) {
                $l++
            }
            $rightStart = $r
            while ($r -lt $Right.Length -and [char]::IsAsciiDigit($Right[$r])) {
                $r++
            }
            $leftNumber = $Left.Substring($leftStart, $l - $leftStart).TrimStart('0')
            $rightNumber = $Right.Substring($rightStart, $r - $rightStart).TrimStart('0')
            if ($leftNumber.Length -ne $rightNumber.Length) {
                return [Math]::Sign($leftNumber.Length - $rightNumber.Length)
            }
            $difference = [string]::CompareOrdinal($leftNumber, $rightNumber)
            if ($difference -ne 0) {
                return [Math]::Sign($difference)
            }
        }
        0
    }

    $reference = & $split $ReferenceVersion
    $difference = & $split $DifferenceVersion

    # Epoch, then upstream version, then revision: the first difference decides.
    for ($part = 0; $part -lt 3; $part++) {
        $result = & $compareParts $reference[$part] $difference[$part]
        if ($result -ne 0) {
            return [int]$result
        }
    }
    0
}
