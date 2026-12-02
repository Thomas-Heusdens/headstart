# PSScriptAnalyzer settings for HeadStart.
# Used by ./build.ps1 -Task Analyze and by the local edit hook:
#   Invoke-ScriptAnalyzer -Path ./src -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
#
# Goal: 0 findings. All default rules run; the formatting rules below are opt-in.
#
# Source: Using PSScriptAnalyzer - https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/using-scriptanalyzer (accessed 2026-12-02). Adapted: settings-file structure (Severity, Rules).
# Source: CodeFormattingOTBS.psd1 - https://raw.githubusercontent.com/PowerShell/PSScriptAnalyzer/main/Engine/Settings/CodeFormattingOTBS.psd1 (accessed 2026-12-02). Adapted: copied the formatting rules and their values; no IncludeRules list, so the default rules keep running.
# Source: ProvideCommentHelp - https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/providecommenthelp (accessed 2026-12-02). Adapted: ExportedOnly set to $false so private functions also need help.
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
        PSUseCorrectCasing         = @{
            Enable = $true
        }
    }
}
