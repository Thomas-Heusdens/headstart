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

## CVEs without a CVSS score

**Question:** how many of the CVEs found on the seven hosts have no CVSS score in the NVD?

**Method (2026-12-03):**

1. All 395 lookup keys sent to OSV `POST /v1/querybatch` in one request (R16), plus one follow-up request for the queries that returned a `next_page_token`. The documentation gives no maximum number of queries per request; results are split into pages above 1,000 vulnerabilities per query or 3,000 per request.
2. CVE IDs taken from the OSV IDs: `DEBIAN-CVE-…` and `UBUNTU-CVE-…` contain the CVE ID; for the 28 `DSA`, `DLA` and `USN` advisories, the CVE IDs come from `aliases` and `upstream` in the full record (`GET /v1/vulns/{id}`, R17).
3. Every CVE ID looked up in the NVD CVE API 2.0 with `cveIds`, at most 100 IDs per request (R18), without an API key, six seconds between requests (R19).
4. A CVE counts as scored when the NVD record has at least one `cvssMetricV2`, `cvssMetricV30`, `cvssMetricV31` or `cvssMetricV40` entry.
5. The CVEs of the `linux` source package were collected separately with `POST /v1/query` (R15), to split the results by package.

**Results:**

| Measure | Value |
| --- | --- |
| OSV vulnerability IDs | 1,858 (1,735 `DEBIAN-CVE`, 95 `UBUNTU-CVE`, 28 advisories) |
| Unique CVE IDs | 1,767 |
| Returned by the NVD | 1,761 (6 not known to the NVD) |
| With a CVSS score | 700 (39.8 %) |
| **Without a CVSS score** | **1,061 (60.2 %)** |
| On the CISA KEV list (NVD `cisaExploitAdd`) | 1: `CVE-2023-4911` in `glibc 2.36-9` (`debian:12.0`) |
| Requests | 2 to OSV `querybatch`, 28 to OSV `vulns`, 18 to the NVD |

| CVE year | CVEs | Without CVSS |
| --- | --- | --- |
| 2025 and earlier | 267 | 5 (1.9 %) |
| 2026 | 1,494 | 1,056 (70.7 %) |

| NVD status of the CVEs without CVSS | CVEs |
| --- | --- |
| Received | 1,052 |
| Deferred | 4 |
| Awaiting Analysis | 2 |
| Rejected | 2 |
| Undergoing Analysis | 1 |

| Newest CVSS version in the record (scored CVEs) | CVEs |
| --- | --- |
| v3.1 | 634 |
| v3.0 | 32 |
| v4.0 only | 12 |
| v2 only | 22 |

| Source package | CVEs | Without CVSS |
| --- | --- | --- |
| `linux` (only `linux-libc-dev 6.12.118-1`, kernel headers on `php:8.2-apache`) | 1,324 | 1,056 (79.8 %) |
| All other source packages | 437 | 5 (1.1 %) |

**Conclusion:**

- Three quarters of the CVEs come from one package: `linux-libc-dev`, the kernel header files, matched to every CVE of the `linux` source package. A container does not run that kernel. Almost all CVEs without a score are recent kernel CVEs with NVD status "Received" (not analysed yet).
- For the other packages a missing score is rare (1.1 %), but it occurs. A ranking that treats a missing score as 0 would put these CVEs last.
- Scored CVEs use four CVSS versions; v3.1 is the most common, but some records only have v2 or only v4.0.
- The NVD record also carries the KEV fields (`cisaExploitAdd`).
- Without an API key, 1,761 CVEs took 18 NVD requests (about two minutes with the recommended pause).

## Shodan CVEDB

**Question:** can Shodan CVEDB fill the gaps in the NVD, or replace the NVD and the KEV catalog?

**What CVEDB offers (R20, R21):** one record per CVE at `https://cvedb.shodan.io/cve/{cve_id}` with `cvss`, `cvss_version`, `epss`, `kev` and an `euvd` block (ENISA's European Vulnerability Database). No API key, updated daily, free for non-commercial use only. There is no lookup of several CVE IDs in one request, and no documented rate limit.

**Method (2026-12-03):** a fixed random sample (`Get-Random -SetSeed 42`) from the CVEs of the NVD measurement: 200 without CVSS in the NVD, 100 with CVSS, plus the one KEV CVE. One request per CVE, 200 ms between requests.

| Result | NVD without CVSS (200) | NVD with CVSS (101) |
| --- | --- | --- |
| Not in CVEDB (HTTP 404) | 85 | 0 |
| CVEDB `cvss` present | 0 | 101 |
| EUVD `cvss` above 0 | 0 | 88 |
| EUVD `cvss` = 0 without `cvss_version` | 115 | 4 |
| EPSS present | 34 | 100 |
| `kev` true | 0 | 1 (`CVE-2023-4911`, the same as the NVD) |

199 of the 200 CVEs without CVSS are `linux` CVEs; all 85 that CVEDB does not know are 2026 `linux` CVEs.

**Conclusion:** CVEDB is not used.

- It has no CVSS where the NVD has none, so it does not fill the gap.
- Its EUVD block reports a missing score as `cvss: 0`. Read as a score, that would make an unscored CVE look harmless.
- One request per CVE: 1,761 requests instead of 18 at the NVD.
- Non-commercial use only.
- What it adds is EPSS, which the NVD record does not have. The KEV flag matched the NVD for the one KEV CVE.

## Existing tools

| Tool | How it finds vulnerable software | Prioritisation and extras | License or price |
| --- | --- | --- | --- |
| OpenVAS (Greenbone) | Authenticated scan: logs in over SSH and runs local security checks on the list of installed packages (R22). Runs on an appliance with a web interface. | Results show CVSS severity and EPSS (R22, R23). | — |
| Vuls | Agentless; remote scan mode over SSH with a public key (R24, R25). Its report needs local vulnerability databases (`go-cve-dictionary`, `goval-dictionary`, `gost`, …); fetching all of them took "over an hour" in the tutorial (R25). | Fast-root mode (root needed on the target) shows processes affected by updates and whether a process listens on a port (R24, R25). CVSS filter. | GPL-3.0 |
| Trivy | One target per command: container image, filesystem, Git repository, virtual machine image or Kubernetes (R26). Scanning servers over SSH is not described. | — | Apache-2.0 |
| Nessus (Tenable) | — | Remediation report: "the actions to take to remediate the largest quantity of vulnerabilities on the network" (R27, 2013). | Commercial |
| Mondoo | — | Ranks remediation by "the biggest security improvement for the lowest effort" (R28). Risk-based vulnerability management is part of the managed service; the free open-source tools offer base vulnerability management (R29). | Open source and paid service |

A ranked list of remediation actions is described for Nessus and Mondoo. Vuls shows running processes, but needs root on the target for it.

## SWOT

SWOT of the approach: agentless over SSH, OSV for matching, the NVD for CVSS, the CISA KEV catalog for active exploitation.

| Strengths | Weaknesses |
| --- | --- |
| Only PowerShell 7 and SSH on the scan machine; no local vulnerability databases. | Only as good as the public data: 1.1 % of the CVEs outside the kernel and 80 % of the kernel CVEs have no CVSS score (see above). |
| OSV matches the source package of the distribution exactly (R13). | A wrong ecosystem or package name returns an empty result, not an error (see above). |
| Lookups grow with releases and patch levels, not with hosts: 729 packages, 395 lookups (see above). | Without an NVD API key: 5 requests per 30 seconds (R19). |
| Free, open data sources. | Debian and Ubuntu only. |

| Opportunities | Threats |
| --- | --- |
| The Belgian NIS2 law of 26 April 2024 (R30) transposes Directive (EU) 2022/2555, whose risk-management measures include "vulnerability handling and disclosure" for essential and important entities (R31, Article 21(2)(e)). | Existing free tools (OpenVAS, Vuls, Trivy) and commercial remediation ranking (Nessus, Mondoo). |
| Red Hat converts its advisories to OSV records and shares them with OSV.dev (R32): the same matching works for the Red Hat family. | The scan machine holds an SSH key that reaches every host. |
| | A report could be mistaken for NIS2 compliance, while it covers part of one measure. |
| | External APIs (OSV, NVD, KEV) can change or go down; the NVD already marks `cveId` as deprecated in favour of `cveIds` (R18). |
