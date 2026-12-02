# PSScriptAnalyzer settings for HeadStart.
#   Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
#
# Goal: 0 findings. All default rules run; the formatting rules below are opt-in.
#
# Adapted from [R1], see docs/REFERENCES.md
@{
    # Information is included on purpose: PSProvideCommentHelp (missing help),
    # PSUseCorrectCasing and PSAvoidUsingPositionalParameters have that severity.
    Severity = @('Error', 'Warning', 'Information')

    Rules    = @{
        # Comment-based help on every function, also the private ones.
        PSProvideCommentHelp       = @{
            Enable                  = $true
            ExportedOnly            = $false
            BlockComment            = $true
            VSCodeSnippetCorrection = $false
            Placement               = 'before'
        }

        # Adapted from [R2], see docs/REFERENCES.md
        # Opening brace on the same line as the keyword ("one true brace style").
        PSPlaceOpenBrace           = @{
            Enable             = $true
            OnSameLine         = $true
            NewLineAfter       = $true
            IgnoreOneLineBlock = $true
        }

        PSPlaceCloseBrace          = @{
            Enable             = $true
            NewLineAfter       = $false
            IgnoreOneLineBlock = $true
            NoEmptyLineBefore  = $false
        }

        # Four spaces per level, no tabs.
        PSUseConsistentIndentation = @{
            Enable              = $true
            Kind                = 'space'
            PipelineIndentation = 'IncreaseIndentationForFirstPipeline'
            IndentationSize     = 4
        }

        # One space around operators, after commas, before braces, around pipes.
        PSUseConsistentWhitespace  = @{
            Enable                                  = $true
            CheckInnerBrace                         = $true
            CheckOpenBrace                          = $true
            CheckOpenParen                          = $true
            CheckOperator                           = $true
            CheckPipe                               = $true
            CheckPipeForRedundantWhitespace         = $false
            CheckSeparator                          = $true
            CheckParameter                          = $false
            IgnoreAssignmentOperatorInsideHashTable = $true
        }

        # The "=" signs in a block of hashtable lines line up under each other.
        PSAlignAssignmentStatement = @{
            Enable         = $true
            CheckHashtable = $true
        }

        # Cmdlet names written with their real casing (Get-ChildItem, not get-childitem).
        # Disabled: this rule crashes PSScriptAnalyzer 1.25.0 at random, see [R7] in docs/REFERENCES.md
        PSUseCorrectCasing         = @{
            Enable = $false
        }
    }
}
