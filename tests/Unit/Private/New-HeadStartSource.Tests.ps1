# Tests for New-HeadStartSource: the factory for HeadStart.Source objects.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

Describe 'New-HeadStartSource' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs New-HeadStartSource inside the module.
        .DESCRIPTION
            New-HeadStartSource is a private function, so it can only be called inside the module.
        .PARAMETER Parameters
            The parameters for New-HeadStartSource, as a hashtable for splatting.
        .EXAMPLE
            Invoke-NewSource -Parameters @{ Name = 'OSV'; Status = 'Unavailable'; Reason = 'HTTP 503.' }
            Returns an Unavailable source.
        #>
        function script:Invoke-NewSource {
            param([hashtable]$Parameters)

            InModuleScope HeadStart -Parameters @{ Splat = $Parameters } {
                param($Splat)
                New-HeadStartSource @Splat
            }
        }

        $script:retrievedAt = [DateTimeOffset]::new(2026, 12, 3, 8, 0, 0, [TimeSpan]::Zero)
        $script:fresh = @{ Name = 'NVD'; Status = 'Fresh'; RetrievedAt = $script:retrievedAt }
    }

    Context 'with valid input' {
        It 'returns an object with PSTypeName HeadStart.Source' {
            $result = Invoke-NewSource -Parameters $script:fresh

            $result.PSObject.TypeNames | Should -Contain 'HeadStart.Source'
        }

        It 'has exactly the fields of the HeadStart.Source contract, in order' {
            $result = Invoke-NewSource -Parameters $script:fresh

            $result.PSObject.Properties.Name -join ',' | Should -Be 'Name,Status,RetrievedAt,Reason'
        }

        It 'creates a Fresh source with a retrieval time and no reason' {
            $result = Invoke-NewSource -Parameters $script:fresh

            $result.Name | Should -Be 'NVD'
            $result.Status | Should -Be 'Fresh'
            $result.RetrievedAt | Should -Be $script:retrievedAt
            $result.Reason | Should -BeExactly $null
        }

        It 'creates a Stale source with a retrieval time and a reason' {
            $parameters = @{ Name = 'KEV'; Status = 'Stale'; RetrievedAt = $script:retrievedAt; Reason = 'Timeout after 30 seconds; expired cache used.' }

            $result = Invoke-NewSource -Parameters $parameters

            $result.Status | Should -Be 'Stale'
            $result.RetrievedAt | Should -Be $script:retrievedAt
            $result.Reason | Should -Be 'Timeout after 30 seconds; expired cache used.'
        }

        It 'creates an Unavailable source with a reason and no retrieval time' {
            $result = Invoke-NewSource -Parameters @{ Name = 'OSV'; Status = 'Unavailable'; Reason = 'HTTP 503 after 3 attempts; no cache.' }

            $result.Status | Should -Be 'Unavailable'
            $result.RetrievedAt | Should -BeExactly $null
            $result.Reason | Should -Be 'HTTP 503 after 3 attempts; no cache.'
        }

        It 'stores a DateTime as a DateTimeOffset, so the time zone is kept' {
            $parameters = @{ Name = 'NVD'; Status = 'Fresh'; RetrievedAt = [datetime]::new(2026, 12, 3, 8, 0, 0, [DateTimeKind]::Utc) }

            $result = Invoke-NewSource -Parameters $parameters

            $result.RetrievedAt | Should -BeOfType [DateTimeOffset]
            $result.RetrievedAt | Should -Be $script:retrievedAt
        }
    }

    Context 'with invalid input' {
        It 'throws when a source with status <_> has no retrieval time' -ForEach @('Fresh', 'Stale') {
            $parameters = @{ Name = 'NVD'; Status = $_; Reason = 'Expired cache used.' }
            if ($_ -eq 'Fresh') {
                $parameters.Remove('Reason')
            }

            { Invoke-NewSource -Parameters $parameters } | Should -Throw -ExpectedMessage '*needs RetrievedAt*'
        }

        It 'throws when an Unavailable source has a retrieval time' {
            $parameters = @{ Name = 'OSV'; Status = 'Unavailable'; RetrievedAt = $script:retrievedAt; Reason = 'HTTP 503.' }

            { Invoke-NewSource -Parameters $parameters } | Should -Throw -ExpectedMessage '*cannot have RetrievedAt*'
        }

        It 'throws when a source with status <_> has no reason' -ForEach @('Stale', 'Unavailable') {
            $parameters = @{ Name = 'NVD'; Status = $_ }
            if ($_ -eq 'Stale') {
                $parameters.RetrievedAt = $script:retrievedAt
            }

            { Invoke-NewSource -Parameters $parameters } | Should -Throw -ExpectedMessage '*needs a reason*'
        }

        It 'throws when a Fresh source has a reason' {
            $parameters = $script:fresh.Clone()
            $parameters.Reason = 'Not needed.'

            { Invoke-NewSource -Parameters $parameters } | Should -Throw -ExpectedMessage '*cannot have a reason*'
        }

        It 'rejects -RetrievedAt $null instead of treating it as no time' {
            $parameters = $script:fresh.Clone()
            $parameters.RetrievedAt = $null

            { Invoke-NewSource -Parameters $parameters } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }

        It 'rejects an invalid value: <Name> = <Value>' -ForEach @(
            @{ Name = 'Name'; Value = '' }
            @{ Name = 'Status'; Value = 'Live' }
            @{ Name = 'Reason'; Value = '' }
        ) {
            $parameters = $script:fresh.Clone()
            $parameters[$Name] = $Value

            { Invoke-NewSource -Parameters $parameters } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
