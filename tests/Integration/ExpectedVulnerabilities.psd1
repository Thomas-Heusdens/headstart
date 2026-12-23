# What a scan of the test host docker/debian12-old must find, and what it must not find.
# Source: the Debian security tracker, not the output of HeadStart. See docs/REFERENCES.md, R82.
@{
    # Known vulnerabilities in the source packages of the image, with the first fixed version for
    # Debian 12. OnKev is only set for the one that is on the CISA KEV list.
    MustFind    = @(
        @{ Cve = 'CVE-2023-4911'; SourceName = 'glibc'; SourceVersion = '2.36-9'; FixedVersion = '2.36-9+deb12u3'; OnKev = 'Yes' }
        @{ Cve = 'CVE-2023-6246'; SourceName = 'glibc'; SourceVersion = '2.36-9'; FixedVersion = '2.36-9+deb12u4' }
        @{ Cve = 'CVE-2024-2961'; SourceName = 'glibc'; SourceVersion = '2.36-9'; FixedVersion = '2.36-9+deb12u6' }
        @{ Cve = 'CVE-2023-5981'; SourceName = 'gnutls28'; SourceVersion = '3.7.9-2'; FixedVersion = '3.7.9-2+deb12u1' }
        @{ Cve = 'CVE-2023-47038'; SourceName = 'perl'; SourceVersion = '5.36.0-7'; FixedVersion = '5.36.0-7+deb12u1' }
        @{ Cve = 'CVE-2024-28085'; SourceName = 'util-linux'; SourceVersion = '2.38.1-5'; FixedVersion = '2.38.1-5+deb12u1' }
        @{ Cve = 'CVE-2023-50387'; SourceName = 'systemd'; SourceVersion = '252.6-1'; FixedVersion = '252.23-1~deb12u1' }
        @{ Cve = 'CVE-2024-12133'; SourceName = 'libtasn1-6'; SourceVersion = '4.19.0-2'; FixedVersion = '4.19.0-2+deb12u1' }
    )

    # Fixed in openssl 3.0.11-1~deb12u2. Installing the SSH server brings a newer openssl.
    MustNotFind = @(
        @{ Cve = 'CVE-2023-5363'; SourceName = 'openssl' }
    )
}
