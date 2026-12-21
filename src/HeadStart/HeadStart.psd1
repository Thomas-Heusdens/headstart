# Module manifest for HeadStart: describes the module to PowerShell (Import-Module, Get-Module).
# Adapted from [R8], see docs/REFERENCES.md
@{
    # The script file that holds the module code.
    RootModule           = 'HeadStart.psm1'
    ModuleVersion        = '0.1.0'

    # Unique ID of this module; never change it.
    GUID                 = '7f37f704-f9c0-40c2-92ae-94630db77ec1'

    Author               = 'Thomas Heusdens'
    CompanyName          = 'Thomas Heusdens'
    Copyright            = '(c) 2026 Thomas Heusdens. MIT License.'
    Description          = 'Agentless vulnerability prioritization for Linux servers.'

    # PowerShell 7.6 or later only (Core edition), the version HeadStart is tested on.
    PowerShellVersion    = '7.6'
    CompatiblePSEditions = @('Core')

    # Explicit lists, never wildcards. A function is only exported when it is listed
    # here and its file is in Public/.
    FunctionsToExport    = @('Invoke-HeadStart')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
