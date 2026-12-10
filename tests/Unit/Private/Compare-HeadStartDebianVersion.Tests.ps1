# Tests for Compare-HeadStartDebianVersion: compares two Debian version numbers by the rules of
# Debian Policy 5.6.12. Every expected result below was checked with dpkg --compare-versions on
# Debian 12, which uses the same rules.

BeforeAll {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../src/HeadStart/HeadStart.psd1'
    Import-Module -Name $manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module -Name HeadStart -ErrorAction SilentlyContinue
}

BeforeDiscovery {
    # -ForEach data is read while Pester discovers the tests, before BeforeAll runs, so the table
    # is built here. Each pair with the result dpkg gives: -1 when the first is older, 0 when they
    # are the same version, 1 when the first is newer.
    $script:dpkgResults = @(
        @{ First = '1.0'; Second = '1.0'; Expected = 0; Rule = 'the same version' }
        @{ First = '1.0'; Second = '1.1'; Expected = -1; Rule = 'a higher number' }
        @{ First = '1.10'; Second = '1.9'; Expected = 1; Rule = 'numbers compared by value, not as text' }
        @{ First = '1.01'; Second = '1.1'; Expected = 0; Rule = 'leading zeros do not count' }
        @{ First = '1.20240101120000123456789'; Second = '1.20240101120000123456788'; Expected = 1; Rule = 'a number longer than 64 bits' }
        @{ First = '1.0~rc1'; Second = '1.0'; Expected = -1; Rule = 'a tilde sorts before the end' }
        @{ First = '1.0~~'; Second = '1.0~'; Expected = -1; Rule = 'two tildes before one' }
        @{ First = '1.0~~a'; Second = '1.0~~'; Expected = 1; Rule = 'a letter after the end of a part' }
        @{ First = '1.0~'; Second = '1.0'; Expected = -1; Rule = 'a tilde before the end' }
        @{ First = '1.0'; Second = '1.0a'; Expected = -1; Rule = 'the end before a letter' }
        @{ First = '1.0a'; Second = '1.0+'; Expected = -1; Rule = 'letters before other characters' }
        @{ First = '1.0+'; Second = '1.0.'; Expected = -1; Rule = 'other characters by their ASCII value' }
        @{ First = '1.0A'; Second = '1.0a'; Expected = -1; Rule = 'upper case before lower case (ASCII)' }
        @{ First = '1.0'; Second = '1.0.0'; Expected = -1; Rule = 'the end before a dot' }
        @{ First = '1:0.1'; Second = '2.0'; Expected = 1; Rule = 'the epoch first' }
        @{ First = '2.0'; Second = '1:1.0'; Expected = -1; Rule = 'no epoch is epoch 0' }
        @{ First = '0:1.0'; Second = '1.0'; Expected = 0; Rule = 'epoch 0 written out' }
        @{ First = '10:1'; Second = '9:2'; Expected = 1; Rule = 'epochs compared by value' }
        @{ First = '1.0-1'; Second = '1.0-2'; Expected = -1; Rule = 'the revision when the upstream version is the same' }
        @{ First = '1.0'; Second = '1.0-0'; Expected = 0; Rule = 'no revision is revision 0' }
        @{ First = '1.0'; Second = '1.0-1'; Expected = -1; Rule = 'no revision before revision 1' }
        @{ First = '1.2.3-1-2'; Second = '1.2.3-1-10'; Expected = -1; Rule = 'the revision starts after the last hyphen' }
        @{ First = '1.0~rc1-1'; Second = '1.0-1'; Expected = -1; Rule = 'a tilde in the upstream version' }
        @{ First = '1.0-1~bpo12+1'; Second = '1.0-1'; Expected = -1; Rule = 'a tilde in the revision (backport)' }
        @{ First = '1.0-1a'; Second = '1.0-1+'; Expected = -1; Rule = 'letters before other characters in the revision' }
        @{ First = '0'; Second = '2.36-9'; Expected = -1; Rule = 'version 0, as OSV uses for "since the start"' }
        @{ First = '2.36-9'; Second = '2.36-9+deb12u4'; Expected = -1; Rule = 'a Debian security update' }
        @{ First = '2.36-9+deb12u10'; Second = '2.36-9+deb12u9'; Expected = 1; Rule = 'update 10 after update 9' }
        @{ First = '7.88.1-10+deb12u5'; Second = '7.88.1-10+deb12u12'; Expected = -1; Rule = 'update 5 before update 12' }
        @{ First = '5.6.1+really5.4.5-1ubuntu0.4'; Second = '5.6.1+really5.4.5-1ubuntu0.3'; Expected = 1; Rule = 'an Ubuntu update' }
        @{ First = '1:1.2.13.dfsg-1'; Second = '1:1.2.13.dfsg-1'; Expected = 0; Rule = 'the same version with an epoch' }
        @{ First = '6.1.27-1'; Second = '6.1.158-1'; Expected = -1; Rule = 'a kernel version' }
    )
}

Describe 'Compare-HeadStartDebianVersion' {
    BeforeAll {
        <#
        .SYNOPSIS
            Test helper: runs Compare-HeadStartDebianVersion inside the module.
        .PARAMETER ReferenceVersion
            The first version.
        .PARAMETER DifferenceVersion
            The second version.
        .EXAMPLE
            Compare-Version -ReferenceVersion '1.0' -DifferenceVersion '1.1'
            Returns -1.
        #>
        function script:Compare-Version {
            param([string]$ReferenceVersion, [string]$DifferenceVersion)

            InModuleScope HeadStart -Parameters @{ ReferenceVersion = $ReferenceVersion; DifferenceVersion = $DifferenceVersion } {
                param($ReferenceVersion, $DifferenceVersion)
                Compare-HeadStartDebianVersion -ReferenceVersion $ReferenceVersion -DifferenceVersion $DifferenceVersion
            }
        }
    }

    Context 'the rules of Debian Policy, checked with dpkg' {
        It 'returns <Expected> for <First> and <Second>: <Rule>' -ForEach $script:dpkgResults {
            Compare-Version -ReferenceVersion $First -DifferenceVersion $Second | Should -Be $Expected
        }

        It 'returns the opposite for <Second> and <First>' -ForEach $script:dpkgResults {
            Compare-Version -ReferenceVersion $Second -DifferenceVersion $First | Should -Be (-$Expected)
        }
    }

    Context 'the result' {
        It 'returns one int: -1, 0 or 1' {
            $result = @(Compare-Version -ReferenceVersion '1.0' -DifferenceVersion '2.0')

            $result.Count | Should -Be 1
            $result[0] | Should -BeOfType ([int])
            $result[0] | Should -Be -1
        }
    }

    Context 'invalid versions' {
        It 'refuses the version <Version>: <Rule>' -ForEach @(
            @{ Version = ''; Rule = 'empty' }
            @{ Version = '1.0 1'; Rule = 'a space' }
            @{ Version = '1.0_1'; Rule = 'an underscore' }
            @{ Version = ':1.0'; Rule = 'an empty epoch' }
            @{ Version = 'x:1.0'; Rule = 'an epoch that is not a number' }
            @{ Version = '1:'; Rule = 'an empty upstream version' }
            @{ Version = '1.0:1'; Rule = 'a colon outside the epoch' }
            @{ Version = '1.0-'; Rule = 'an empty revision' }
            @{ Version = '-1'; Rule = 'an empty upstream version before the revision' }
            @{ Version = "1.0`n2.0"; Rule = 'a line break' }
        ) {
            { Compare-Version -ReferenceVersion $Version -DifferenceVersion '1.0' } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
            { Compare-Version -ReferenceVersion '1.0' -DifferenceVersion $Version } | Should -Throw -ErrorId 'ParameterArgumentValidationError*'
        }
    }
}
