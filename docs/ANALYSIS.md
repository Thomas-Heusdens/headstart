# Analysis

Measurements on real package data that the design of HeadStart is based on.

## Unique package versions

**Question:** if every unique package version is looked up once, how many lookups does a fleet need?

**Method (2026-12-03):** seven official Docker Hub images, each started once with `docker run --rm` (no SSH, nothing installed). In each container:

```
dpkg-query -W -f '${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n'
```

Only packages with status `ii` (desired: install, status: installed) are counted (R12). The architecture suffix (`:amd64`) is removed from the package name. A lookup key is release + source package + source version: binary packages built from the same source package, such as `apache2` and `apache2-bin`, share that key.

| Image | Digest | Release | Installed packages | Unique source versions |
| --- | --- | --- | --- | --- |
| `debian:11` | `sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9` | Debian 11 | 96 | 68 |
| `debian:12` | `sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75` | Debian 12 | 88 | 63 |
| `debian:12.0` | `sha256:3d868b5eb908155f3784317b3dda2941df87bbbbaa4608f84881de66d9bb297b` | Debian 12 | 88 | 63 |
| `debian:13` | `sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2` | Debian 13 | 78 | 55 |
| `php:8.2-apache` | `sha256:b984866993ba8189f1df9f4fc4a09be9ad7603fd27b20e42a693c830f751f98d` | Debian 13 | 186 | 103 |
| `ubuntu:22.04` | `sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb` | Ubuntu 22.04 | 101 | 70 |
| `ubuntu:24.04` | `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | Ubuntu 24.04 | 92 | 66 |

**Results:**

| Measure | Value |
| --- | --- |
| Installed packages on all seven hosts | 729 |
| Unique binary package versions | 609 |
| Unique source package versions | 394 |
| Lookup keys (release + source package + version) | 395 |

| Comparison | Result |
| --- | --- |
| Same release, same patch level (`debian:13` and `php:8.2-apache`) | all 55 source versions of `debian:13` are also on `php:8.2-apache`: the second host adds no lookup |
| Same release, different patch level (`debian:12.0` and `debian:12`) | 38 of 63 source versions are equal, 25 differ (security and point-release updates) |
| Different releases (Debian 11, 12, 13, Ubuntu 22.04, 24.04) | one source version is shared (`xxhash 0.8.1-1`, Debian 12 and Ubuntu 22.04); package names are shared, their versions are not |

**Conclusion:**

- The number of lookups grows with the number of distinct releases and patch levels in a fleet, not with the number of hosts. Hosts on the same release and patch level add no lookups.
- Looking up per source package instead of per binary package reduces 609 lookups to 395.

**Limits:** container images are minimal (78 to 186 packages); a full server has more packages. Seven hosts, no packages installed by hand.

## OSV ecosystem names

**Question:** which ecosystem name does OSV expect for each Debian and Ubuntu release, and what happens with a wrong one?

**Sources:** the OSV schema defines the names (R13): `Debian:<RELEASE>` with the numeric release, `Ubuntu:<YY.MM>` with a mandatory `:LTS` suffix for LTS releases, and `:Pro:` for Ubuntu Pro (ESM) fixes. In both, the package name is the source package. The OSV ecosystem list only contains the base names `Debian` and `Ubuntu` (R14).

| Release | `/etc/os-release` (`ID`, `VERSION_ID`, `VERSION`) | OSV ecosystem |
| --- | --- | --- |
| Debian 11 | `debian`, `11`, `11 (bullseye)` | `Debian:11` |
| Debian 12 | `debian`, `12`, `12 (bookworm)` | `Debian:12` |
| Debian 13 | `debian`, `13`, `13 (trixie)` | `Debian:13` |
| Ubuntu 22.04 | `ubuntu`, `22.04`, `22.04.5 LTS (Jammy Jellyfish)` | `Ubuntu:22.04:LTS` |
| Ubuntu 24.04 | `ubuntu`, `24.04`, `24.04.5 LTS (Noble Numbat)` | `Ubuntu:24.04:LTS` |

The ecosystem follows from `ID` and `VERSION_ID`; for Ubuntu, `LTS` in `VERSION` gives the suffix. The five files and the expected names are saved in `tests/Fixtures/os-release/`.

**Test queries (2026-12-03):** `POST /v1/query` (R15) with package name, ecosystem and version.

| Ecosystem | Package | Version | Result |
| --- | --- | --- | --- |
| `Debian:12` | `glibc` | `2.36-9` (from `debian:12.0`) | 54 vulnerabilities |
| `Debian:13` | `glibc` | `2.41-12+deb13u5` | 14 vulnerabilities |
| `Ubuntu:22.04:LTS` | `glibc` | `2.35-0ubuntu3` | 50 vulnerabilities |
| `Ubuntu:22.04:LTS` | `glibc` | `2.35-0ubuntu3.18` | 7 vulnerabilities |
| `Debian:11` | `glibc` | `2.31-13` | 6 vulnerabilities, all `DLA-…` advisories |
| `Debian:11` | `glibc` | `2.31-13+deb11u14` | 0 vulnerabilities |
| `Debian:bookworm` (codename) | `glibc` | `2.36-9` | 0, no error |
| `Debian:12` | `libc6` (binary package) | `2.36-9` | 0, no error |
| `debian:12` (lower case) | `glibc` | `2.36-9` | HTTP 400 |
| `Ubuntu:22.04` (no `:LTS`) | `glibc` | `2.35-0ubuntu3` | 50, same as with `:LTS` |

**Conclusion:**

- A wrong ecosystem name or a binary package name returns an empty result, not an error. An exact mapping from `/etc/os-release` to the ecosystem, and querying by source package, are required; otherwise a vulnerable host looks clean.
- For `Debian:11`, the results only contained `DLA-…` advisories, also for the up-to-date `glibc`, while `Debian:12` and `Debian:13` also list `DEBIAN-CVE-…` entries for issues without a fix (such as `DEBIAN-CVE-2010-4756` on `glibc`). Zero results for a Debian 11 package therefore says less than zero results for Debian 12 or 13.
