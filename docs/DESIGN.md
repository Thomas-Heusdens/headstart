# Design

The design choices in HeadStart: the alternatives considered, the choice, and why.

## Static analysis rule set

- **Alternatives:** PSScriptAnalyzer's default rules at Error and Warning only; the built-in `PSGallery` preset; all default rules at every severity plus formatting rules.
- **Choice:** the last one, in `PSScriptAnalyzerSettings.psd1`: every default rule at Error, Warning and Information, comment-based help required on private functions too, and the formatting rules of the official OTBS preset (R1, R2).
- **Why:** the missing-help rule has severity Information and only checks exported functions by default, so the other two options never require help on every function. The formatting rules make every file look the same. Any finding counts as a failure.
- **Exception:** `PSUseCorrectCasing` (correct capitals in command names) is disabled. In PSScriptAnalyzer 1.25.0 it crashes the analysis at random, on any file (R7). Retrying after a crash was the alternative, but the plain `Invoke-ScriptAnalyzer` command could still fail. PowerShell ignores case, so only a cosmetic check is lost.

## Build tasks

- **Alternatives:** separate commands for analysis and tests; one `build.ps1` that always runs every check, including integration tests; one `build.ps1` with tasks and a quick default.
- **Choice:** the last one. `./build.ps1` runs static analysis and unit tests; `-Task` selects `Analyze`, `Test`, `Test-Integration` or `All`. Every selected task runs, also after a failure, and the exit code is 0 only when all passed.
- **Why:** one command to remember, and the default stays fast because unit tests need no network or test servers. Running every task gives the full picture in one go, and the exit code lets a pipeline use the same script.

## Docker test hosts

- **Choice:** three containers with Docker Compose, each for something else: `debian13` runs systemd, so running services can be read; `ubuntu2404` is the other supported system and has no systemd; `debian12-old` has old packages with known vulnerabilities. Its image is pinned by digest, so its base packages stay the same.
- **systemd without `--privileged`:** systemd must write to its cgroups, which Docker makes read-only. `writable-cgroups=true` (Docker Engine 28 or newer, R79) opens only that. Rejected: `--privileged` (gives the container nearly all rights on the Docker host) and mounting `/sys/fs/cgroup` of the host (the container could then write to the cgroups of the host and of other containers).
- **Key:** Compose writes the public key from the variable `HEADSTART_TEST_PUBLIC_KEY` into each container when it is created (R80), so no key is in an image or in Git. Without the variable no host starts. Rejected: a build argument (the image has to be built again for every key) and a file mounted from Windows (its permissions are too open for sshd).
- **Fixed user ID 2000 for `scanuser`:** the key file must belong to that user, and `ubuntu:24.04` already has a user with ID 1000.
- **Expected vulnerabilities:** `tests/Integration/ExpectedVulnerabilities.psd1` lists eight CVEs in six source packages of `debian12-old`, with the first fixed version from the Debian security tracker (R82), and one CVE that is already fixed in the installed `openssl`. Rejected: saving what a scan finds as the expected result (a mistake in HeadStart would become the expectation) and comparing the complete list of findings (it changes every time a new CVE is published).
- **Limited access:** the ports are published on `127.0.0.1` only, login works with a key only, `scanuser` has no password and no sudo, and the two hosts without systemd run with `no-new-privileges` (R81).

## Integration test

- **Alternatives for the data sources:** saved answers of OSV, NVD and KEV, or the real ones.
- **Choice:** the real ones, with an empty cache for every run. The unit tests already use saved answers; this test is the one place that notices when a source changes. The price is that it needs internet access, so a source that does not answer has its own test, which fails with its name and reason.
- **One scan, many checks:** the hosts are started and scanned once, and each test checks one part of the result. A scan per test would take more than a minute each.
- **Own key and `known_hosts`:** every run makes a new key and reads the host keys inside the containers with `docker compose exec`, in a temporary folder that Pester removes. Rejected: `ssh-keyscan` (it trusts whatever answers, so the host key check would prove nothing) and the user's own ssh files (a test must not change them).
- **Clean up:** the hosts are removed in `AfterAll`, which Pester also runs when the start or the scan failed. The images stay, so the next run starts faster.
- **Without Docker the test fails:** a skipped test would look like a passed one in the summary.

## One command for a run

- **Alternatives:** several public commands that the user connects; one public command that does everything.
- **Choice:** the second. `Invoke-HeadStart` is the only exported function.
- **Why:** the user cannot skip a step or connect the steps in a wrong order. `-PassThru` returns the run result for whoever wants to do more with it. `-Setting` can change any setting for one run, so a new setting needs no new parameter.
- **Stop early or not at all:** the settings, the log and report folders and the host list are checked before the first host. A run can take many minutes, and finding out at the end that the report cannot be written would waste it. Writing a small file is the only certain check. After that, a failing host or data source never stops the run.
- **Lines for the user:** they go to the information stream with `Write-Information`. `Write-Host` was the alternative, but PSScriptAnalyzer warns about it. The result of `-PassThru` stays separate from these lines, and `-InformationAction Ignore` hides them.
- **Warnings in the log:** the steps write normal warnings and errors and do not know the log. `Receive-HeadStartOutput` stands behind each step and logs them. The alternative, passing the log settings to every function, would give each of them three extra parameters.
- **Hosts are checked one by one:** checking them at the same time would need a second parallel function, next to the one for the collection. Known limit: a host that does not answer can take `ConnectTimeoutSeconds` (default 5) for the name and again for the port, so 100 such hosts take more than 8 minutes. A host that does answer is quick: 0.2 to 0.3 seconds on the local test containers. A progress bar shows how far it is.

## Standard objects

- **Alternatives:** PowerShell classes; hashtables; `[PSCustomObject]` with a `PSTypeName`, built by one factory function per object type.
- **Choice:** the last one. `New-HeadStartHost` builds every `HeadStart.Host`, `New-HeadStartPackage` every `HeadStart.Package`, `New-HeadStartFinding` every `HeadStart.Finding`, `New-HeadStartAction` every `HeadStart.Action`, `New-HeadStartSource` every `HeadStart.Source` and `New-HeadStartRunResult` every `HeadStart.RunResult` (fields in `docs/ARCHITECTURE.md`).
- **Why:** a class defined in a module is not visible outside it without `using module`, cannot be redefined in a running session and is harder to mock in Pester. A hashtable has no type name, so a test or exporter cannot check what it received. The factory checks every field once, so every component gets the same fields in the same order.
- **Host status:** one status per check step (`NameNotResolved`, `PortUnreachable`, `LoginFailed`, `NotSupported`, `CollectFailed`) shows where a host failed; the details go in `Reason`, which every failure status requires. Unknown operating system data stays `$null`.
- **Ecosystem on the host:** a wrong OSV ecosystem name returns an empty result instead of an error (`docs/ANALYSIS.md`), so the name is stored once on the host, next to the OS data it comes from.
- **Package to host:** a package holds its `HeadStart.Host` object, checked with `[PSTypeName('HeadStart.Host')]` (R33). Alternatives were a text key `address:port` (needs a format that also works for IPv6 addresses, and a lookup) and copying `Address` and `Port` (the address alone is not unique: several hosts can share an address with different ports).
- **Binary and source package:** vulnerability data uses the source package (`docs/ANALYSIS.md`); the administrator sees the binary package. A package keeps both.
- **Running:** `Yes`, `No` or `Unknown`, default `Unknown`, instead of a boolean, so an unknown state never reads as "not running".
- **One finding per CVE:** alternatives were one finding per OSV record (one CVE often has several records, such as `DEBIAN-CVE-…` and a `DSA-…`, so it would be counted twice) and one finding per package with a list of CVEs (CVSS and KEV belong to a CVE, not to a package). A finding holds one CVE and every OSV record that reports it.
- **Not assessed is a finding:** a package that could not be looked up gets a `NotAssessed` finding with an explanation, so it shows up in the results instead of disappearing as if it were safe.
- **No score is `$null`:** `Cvss` and `Score` are nullable numbers that reject an explicit `$null`, so a missing score can never become 0. `OnKev` is `Yes`, `No` or `Unknown` for the same reason as `Running`. `Score` needs an `Explanation`, so every score can be traced back to why it was given.
- **One action per ecosystem and source package:** alternatives were one action per package and fixed version (two CVEs fixed in different versions of one package would give two actions, although only the newest is installed), per binary package (`libssl3` and `openssl` would be two actions for one update) and per host (no list across hosts). The target version is a fixed version of one of the findings. The ecosystem is part of the group because a CVE has a different fixed version on Debian 12 and Ubuntu 22.04. CVEs without a fix go into a separate `NoPatch` action, so an `Update` only lists CVEs it really closes.
- **Action fields derived from findings:** the alternative was a caller that passes every field, as for the other objects. Then the hosts, CVEs or score of an action could contradict its findings, and each exporter would count them again. `New-HeadStartAction` takes the findings and the target version and computes the rest. `KevCves` is `$null` when the KEV status of a CVE is `Unknown`, so an empty list always means "checked, none exploited".
- **Findings without a CVE in an action:** the KEV catalog lists CVEs, so such a finding always has `OnKev` `Unknown`. Counting it would set `KevCves` to `$null` for the whole action and hide an exploited CVE next to it, so it is left out of `KevCves`; an action with only such findings has `$null`. Their OSV IDs are in `OtherIds`. Rejected: putting them in `Cves` (they are not CVEs, so the number of CVEs an update closes would be wrong) and leaving them out (a vulnerability would disappear from the action).
- **Sorted lists in an action:** package names, CVEs and OSV IDs are kept in a `SortedSet` with ordinal order, so the same findings give the same action on every computer (R67). `Sort-Object -Unique` follows the language settings and ignores letter case, while OSV IDs are case-sensitive (R17).
- **Data source state as an object:** alternatives were fixed fields per source (`OsvStatus`, `NvdAge`; adding a source would change the object that holds them) and hashtables (no type name). A `HeadStart.Source` holds one source: `Fresh`, `Stale` or `Unavailable`, the retrieval time of the oldest data used, and a reason when live data was not used (same rule as `Reason` on a host). The time is a `DateTimeOffset`, so it keeps its time zone, and the age of the data is computed from it and the start of the run, not from the current time.
- **A complete run result:** `New-HeadStartRunResult` checks that every package's host, every finding's package and every finding of an action is part of the result, so a report never meets an object it does not know. The alternative, no checks, is simpler, but a grouping mistake would only show up as a strange report. Coverage (`HostsTotal`, `HostsScanned`) is counted in the factory, for the same reason as the action fields. A run in which every host failed is valid: it still reports the coverage and the reasons.
- **Lists instead of arrays:** every array has its own `Address()` method, so `$hosts.Address` on an array returns that method instead of the address of each host. The collections in `HeadStart.Action` and `HeadStart.RunResult` that hold hosts are therefore Lists; in `HeadStart.RunResult` all collections are, for consistency.
- **Set checks instead of loops:** the relations are checked with `HashSet.IsSubsetOf`, one .NET call per relation, with objects compared by identity. Measured with 1,000 hosts and 700,000 packages: about 25 seconds with a PowerShell loop over every package, 1.7 seconds with the set checks.

## Host address and user name checks

- **Alternatives:** only "not empty" (any text reaches ssh); `[System.Net.IPAddress]::TryParse` plus `[System.Uri]::CheckHostName`; strict rules written out in one function.
- **Choice:** the last one. `Test-HeadStartAddress` accepts an IPv4 address of four numbers from 0 to 255 without leading zeros, an IPv6 address without brackets or zone, or a host name of letters, digits and hyphens with labels of at most 63 characters, a name of at most 255 characters and a last label that is not only digits (R37, R38). `New-HeadStartHost` calls it in a `ValidateScript`, so no `HeadStart.Host` can hold another address. The user name must be 1 to 32 lowercase letters, digits, `_` or `-`, starting with a letter or `_`: a stricter form of the `useradd` rules (R39).
- **Why:** both values are passed to ssh. Without a check, an address like `-oProxyCommand=…` would be read as an ssh option and run a command on the scanning machine, and `user@host` or `host:22` would silently change who or what is reached. `TryParse` alone also accepts `1` as `0.0.0.1`, and a leading zero (`010`) is read as octal by some tools (R40), so the same text could reach different hosts. The patterns end with `\z`, not `$`, because `$` also matches before a final line break.
- **One rule:** the host list creates every host with `New-HeadStartHost` and reports the factory's own message with the row number, so the rules and their wording exist only once.

## Host list

- **Alternatives for bad rows:** skip them with a warning and scan the rest; stop at the first bad row; check every row and stop with one error that lists them all.
- **Choice:** the last one. `Import-HeadStartHostList` throws before any host is returned, with the row number and the reason of every bad row. An exact repeat of a row (same address ignoring case, port and user) is skipped with a warning; the same address and port with another user is an error.
- **Why:** a skipped row is a host that is never scanned, so it would silently lower the coverage of the report. Stopping at the first bad row means fixing a file one error per run. A repeated row changes nothing, so it only gets a warning; two users for one host is ambiguous, so the user has to choose.
- **Only known columns:** `Address`, `User` and `Port`, in any order and case. Any other column is refused, so a password or key can never be read from the file; a name that looks like one (`Password`, `pwd`, `SshKey`, …) gets an extra reminder that HeadStart logs in with SSH keys only. The values of an unknown column or of extra values on a row are never shown.
- **One line at a time:** `Import-Csv` skips blank lines (so row numbers would shift) and drops extra values without a word. Each line is therefore read with `ConvertFrom-Csv`, which keeps the CSV quoting rules, and one extra column name catches extra values. 5,000 lines take about a quarter of a second.
- **Delimiter:** `,` by default, `;` with `-Delimiter ';'`, because Excel with Belgian or Dutch regional settings saves CSV files with semicolons. A header that is one column containing the other delimiter gets a message that names the right option.
- **A List as result:** the hosts are returned as one `List`, not sent one by one, so the caller never gets an array (see "Lists instead of arrays").

## Configuration

- **Alternatives for the defaults:** only in the shipped `config/HeadStart.Config.psd1` (a user who leaves a setting out of their own file would get no value); spread over the functions that use them; one table in the function that reads the settings.
- **Choice:** the last one. `Import-HeadStartConfig` holds every setting with its default, type and limits. It applies the configuration file over the defaults and the overrides over the file, so a value passed on the command line wins. `config/HeadStart.Config.psd1` lists the same settings and values for the user, and a test checks that the two match.
- **Why:** one place defines every setting, so no number is hidden in the code, and a file only needs the settings it changes.
- **Unknown settings are refused, not ignored:** a typo such as `MaxParalel` would otherwise silently keep the default, and a password or API key put in the file would be read. The error names the setting but never repeats its value, and lists every problem at once.
- **Settings that depend on each other:** `CommandTimeoutSeconds` must be at least `ConnectTimeoutSeconds`, because the time for a command includes its connection; otherwise a slow connection would be stopped as a time-out of the command. The check runs on the final values, after the file and the overrides, so an override can fix a value from the file. In the same way, at least one of the three score weights must be more than 0, because the score is divided by their sum.
- **Addresses:** a data source address (`OsvApiUrl`) must be an absolute `https` address without a query or fragment, because HeadStart adds the path of each request to it. A wrong address stops the run before any host is scanned, not at the first request.
- **Read as data:** the file is read with `Import-PowerShellDataFile`, which imports the data without running code (R34); `Invoke-Expression` or dot-sourcing would run any command in the file. A value must already have the right type (`'22'` as text is refused for a port) instead of being converted.
- **Numbers with decimals:** a CVSS score has one decimal, so `AssumedCvss` is a `double` setting, and so are the three score weights. Rejected: whole numbers in tenths (`70` for 7.0), which a user misreads. The data file gives `7` as an `int` and `7.0` as a `double`, so both are accepted and kept as a `double`; text, `$true`, a decimal literal (`7.0d`), NaN and infinity are refused.
- **Result as an object:** the settings are returned as a `HeadStart.Config` object instead of a hashtable, so the fields have a fixed order and a function can check what it receives, like the other objects.

## Logging

- **Alternatives:** one log file that grows with every run; JSON lines (one JSON object per line); one plain-text file per run.
- **Choice:** the last one. `Write-HeadStartLog` adds one line per message to `HeadStart-<run start>.log` in `LogPath`: the time with its UTC offset (R36), the level and the message. Levels are `Error`, `Warning`, `Info` and `Verbose`; only messages at or above `LogLevel` go to the file, and every line also goes to the verbose stream.
- **Why:** one file per run is easy to find, send or delete, and needs no rotation. Plain text can be read without tools; JSON lines are easier for a machine to parse but harder for a person. The run start names the file, so every message of a run lands in the same file without shared state in the module.
- **Values, not the configuration object:** the function takes `LogPath`, `RunStart` and `MinimumLevel` as parameters; a caller passes them once with splatting. The function can be tested without building a configuration.
- **Text only:** a `[string]` parameter would turn an object into text with all its fields (`@{User=…; Password=…}`). The message is therefore checked with `ValidateScript` (R33) and anything other than a string is refused.
- **One line per message:** line breaks in a message are replaced by ` | `. Otherwise text from outside, such as an ssh error, could add a line that looks like a separate log entry (log forging, R35).
- **A write error does not stop the run by itself:** the function reports it with `Write-Error`, so the caller chooses with `-ErrorAction` whether a missing log stops the run.

## Host name lookup

- **Alternatives:** `Resolve-DnsName` (part of the Windows DnsClient module, documented only for Windows Server, R43); `[System.Net.Dns]::GetHostAddresses` (waits as long as the name resolver of the computer does); `[System.Net.Dns]::GetHostAddressesAsync` with a time limit on the wait.
- **Choice:** the last one. `Resolve-HeadStartHostName` starts the lookup and waits at most `ConnectTimeoutSeconds` with `Task.Wait` (R41, R42). A failed lookup, a name without addresses and a lookup that takes too long each give an error with its own ID (`HeadStartNameNotResolved`, `HeadStartNameLookupTimedOut`), the reason and what to check.
- **Why:** the .NET class works the same on every system PowerShell 7 runs on, and the time limit keeps one slow DNS answer from holding up a run. The error is written with `Write-Error` and does not stop the caller by itself, so a host that cannot be resolved can get a status and a reason instead of stopping the run.
- **Lookup in its own function:** a .NET method cannot be replaced by a Pester mock, and unit tests may not use the network. `Invoke-HeadStartHostNameLookup` holds only the .NET call and returns the running task; the tests of `Resolve-HeadStartHostName` mock it with tasks that finish, fail or never finish, so the time limit and every error are tested without a DNS server. Its own tests use IP addresses, which are returned without a query (R41).

## Reading os-release

- **Alternatives:** running the file as a script (dot-sourcing or `Invoke-Expression`); `ConvertFrom-StringData`; a small parser of its own.
- **Choice:** the last one. `ConvertFrom-HeadStartOsRelease` reads every `NAME=value` line into a hashtable, removes double or single quotes, turns the escapes `\"`, `\\`, `\$` and `` \` `` inside double quotes into the plain character, skips comments, blank lines and other lines, and keeps the last value of a repeated name. These are the rules of the os-release format (R44).
- **Why:** the text comes from the scanned host, so running it would run that host's commands on the scanning machine; the format itself supports no shell features (R44). `ConvertFrom-StringData` was tried: it keeps the quotes (`"Debian GNU/Linux"`), stops with an error on a repeated name, and treats every backslash as an escape (`\t` becomes a tab, `\p` is an error).

## Supported operating systems

- **Alternatives:** accept every system whose `ID` or `ID_LIKE` is `debian` or `ubuntu`; a list of supported releases in the configuration; fixed rules for `ID` and `VERSION_ID`.
- **Choice:** the last one. `Get-HeadStartEcosystem` accepts `ID` exactly `debian` with a whole number as `VERSION_ID` (`Debian:12`) and `ID` exactly `ubuntu` with a `VERSION_ID` such as `22.04` (`Ubuntu:22.04`, plus `:LTS` when `VERSION` holds the word `LTS`), following the OSV ecosystem names (R13). Everything else gets the error `HeadStartOsNotSupported` with the reason.
- **Why:** a wrong ecosystem name gives an empty OSV result, so a vulnerable host would look clean (`docs/ANALYSIS.md`). A system that is only like Debian, such as Kali, has its own package versions, and Debian testing has no release number, so neither has an ecosystem of its own. A release list would need an update for every new Debian or Ubuntu release, while the rules already give the right name for it.
- **Host values in the reason:** the `ID` and `ID_LIKE` of the host are only repeated when they have the form the os-release format allows (lower-case letters, digits, `.`, `_` and `-`, R44); otherwise the reason says the ID is not valid.

## SSH calls

- **Alternatives for the result:** return the exit code, output and error text and let each caller read the ssh messages; or classify the failure where ssh is called.
- **Choice:** the last one. `Invoke-HeadStartSsh` is the only function that starts ssh. It returns the output lines on success and otherwise writes one error with its own ID (`HeadStartSshNameNotResolved`, `HeadStartSshConnectFailed`, `HeadStartSshHostKeyRejected`, `HeadStartSshLoginFailed`, `HeadStartSshCommandFailed`, `HeadStartSshFailed`), the reason, what to check and the last ssh message. Exit code 255 is an ssh error, any other code comes from the remote command (R45).
- **Why:** the knowledge of ssh's messages sits in one file, so every function that runs a command on a host gets the same reasons. The messages were captured from a real ssh against a test container (`tests/Fixtures/ssh/SshResults.psd1`), and the tests replay them.
- **Fixed options:** `BatchMode=yes`, so ssh never asks for a password or for confirmation of a new host key; `ConnectTimeout` from `ConnectTimeoutSeconds`; port and user as separate options (`-p`, `-l`) instead of `user@host`, and `--` before the address, so no value can be read as an option (R45, R46).
- **Separate ssh configuration:** the optional setting `SshConfigPath` gives ssh a configuration file with `-F`, so a scan can have its own key and `known_hosts` file. ssh then reads neither the configuration of the user nor the one of the system (R45). Rejected: a setting per ssh option, such as the key (each one more would change every function between the settings and ssh), and only `~/.ssh/config` (a scan with its own key would mean editing a personal file). The fixed options win over the file, because ssh uses the first value it gets and reads the command line first (R46). Options that HeadStart does not set, such as `StrictHostKeyChecking`, do follow the file, as they follow `~/.ssh/config`. A file that does not exist stops the run before the first host. `Import-HeadStartConfig` makes the path absolute, so it does not depend on the current folder of the ssh process.
- **Fixed commands:** the caller picks a command by name (`OsRelease`, `DpkgPackages`, `RunningServices`); the command text lives in the function and only reads. No value from outside is added to it. The tests compare each command with its exact text, so a change to a remote command always changes a test too.
- **Host keys:** HeadStart leaves `StrictHostKeyChecking` at the default of ssh, which never adds a new key without confirmation and refuses a changed key (R46); with `BatchMode` an unknown key is refused. Rejected: `accept-new` (silently trusts the first key it sees, and writes to the user's `known_hosts`) and `no` (also accepts a changed key, so a man-in-the-middle would go unnoticed). A changed key gets its own reason, because it can mean an attack.
- **Through `Invoke-HeadStartProcess`:** ssh runs without a shell and with an empty standard input, and its output lines, error lines and exit code come back as data. With the call operator `&`, a non-zero exit code can become an exception when `$PSNativeCommandUseErrorActionPreference` is on (R47), standard error arrives mixed into the output as error records, and nothing limits how long ssh runs.
- **Time limit:** the whole ssh call, connection included, takes at most `CommandTimeoutSeconds` (default 60). `ConnectTimeout` only limits the connection: a host that accepts it and then stops answering would keep the run waiting. When the time is up, ssh is stopped and the error `HeadStartSshTimedOut` names the host, port, command and limit, and says what to do.
- **Text from the host:** the ssh message in a reason is cut to one line of at most 200 characters, without control characters, because a remote command's error text comes from the host.

## Host check

- **Alternatives:** let ssh find every problem (it also reports an unknown name or a closed port); or check the name and the port first, each as its own step, before ssh logs in.
- **Choice:** the last one. `Test-HeadStartHost` runs name lookup, port check (`Test-Connection -TcpPort`, one TCP connection attempt, R48), ssh login with os-release, and the ecosystem check, and stops at the first step that fails.
- **Why:** each failure gets its own status from a step that tests only that one thing, also when the ssh client gives an unclear message (on Windows, a closed port shows as "Connection to UNKNOWN port -1"). The port check needs no login, so a closed port never looks like a login problem. The ssh errors are still mapped to a status, because a name or a port can change between two steps: a host key or login problem gives `LoginFailed`, a missing os-release file gives `NotSupported` (an unknown system is never treated as supported).
- **Time-out is `LoginFailed`:** a host where ssh does not finish within `CommandTimeoutSeconds` gets `LoginFailed`, because the step "log in and read os-release" did not succeed; the reason says it timed out. A separate status was the alternative, but the status names the failing step and the reason already gives the cause, like the other ssh errors of that step.
- **Status, not error:** a failing host writes no error and never stops the run; its status and reason are in the returned object. Only a missing ssh program stops the run, because then no host can be checked.
- **New object:** every result is made by `New-HeadStartHost`, so its checks apply (a failure status always has a reason, `Ready` never has one), and the host from the host list is not changed.

## Running a program with a time limit

- **Alternatives:** the call operator `&` (waits as long as the program runs, with no time limit); `Start-Process` (can only send the output to files); a thread job with `Wait-Job -Timeout` (runs in another runspace, where Pester mocks do not apply); a .NET `Process` started and watched by the function itself.
- **Choice:** the last one. `Invoke-HeadStartProcess` starts the program without a shell, waits at most `TimeoutSeconds` and returns the output lines, the error lines, the exit code and whether the time limit was reached (R49, R50).
- **Why:** a program that hangs must never hold up the run. When the time is up, the program and every process it started are stopped (`Kill(true)`, R50), also when the run itself is stopped, so nothing keeps running in the background.
- **Arguments as a list:** each argument goes into `ArgumentList`, which escapes it itself (R49). No command line is built by hand, so a space, quote or semicolon in an argument cannot split it or add another one.
- **Empty standard input:** the program gets a standard input that is closed at once. A program that tries to read input, such as a password prompt, gets "end of input" instead of waiting.
- **Both streams at the same time:** standard output and standard error are read in the background together. Reading one after the other can block for good when the program fills the other one first (R49).
- **UTF-8:** the output is decoded as UTF-8, the encoding Debian and Ubuntu use, instead of the code page of the scanning computer.

## Reading the dpkg package list

- **Alternatives for the source:** the default output of `dpkg -l` (columns for people, with names cut off); reading `/var/lib/dpkg/status` directly; `dpkg-query -W` with a format of its own.
- **Choice:** the last one. `ConvertFrom-HeadStartDpkgOutput` reads one line per package with five fields separated by tabs: the status abbreviation, the package name, its version, the source package name and the source version (R12). The source fields are kept, because OSV lists Debian and Ubuntu packages by source package (R13, `docs/ANALYSIS.md`).
- **Which packages:** a package is kept when its files can be on disk, also in a broken or unfinished state (half-installed, unpacked), because such a package can still be vulnerable. Skipped are packages that are not installed and removed packages whose configuration files are left (status `rc`), because their programs are gone (R12).
- **One package per version:** dpkg lists a package installed for two architectures (`libc6` for `amd64` and `i386`) once per architecture, with the same name and version. It is returned once, so it is looked up and reported once.
- **Strict checks:** every value comes from the host. Names must follow the Debian rules for package names and versions the rules for version numbers (R51), so a value with a space, a quote or a command never gets further.
- **Error per line:** an invalid line gets the error `HeadStartDpkgLineInvalid` with the line number, the reason and the line (one line of at most 200 characters, without control characters), and the other lines are still read. Rejected: stopping at the first bad line (the caller loses the whole list) and skipping it without an error (a package would silently be missing). The caller decides with `-ErrorAction` what an invalid line means.
- **Tested on real output:** the tests read saved output of Debian 12, Ubuntu 24.04 and a Debian 12 with a second architecture and a removed package (`tests/Fixtures/dpkg/`).

## Reading the service list

- **Format:** one line per running service with three fields separated by tabs: the service name, the program it starts and the packages that own that program. A host without systemd gives only the line `HEADSTART-NO-SYSTEMD`. `ConvertFrom-HeadStartServiceOutput` returns whether systemd answered and the package names, sorted and each once.
- **Packages, not services:** a service only counts through the package that owns its program. A service without a program, or with a program that belongs to no package (such as `/opt/app`), adds nothing and gets a verbose message.
- **Owners as dpkg gives them:** the architecture is removed (`libc6:amd64` is `libc6`), and a file owned by several packages (`a, b`) counts for each of them.
- **Empty is not "no services":** a host with systemd always runs services (the journal at least), so an empty list gets the error `HeadStartServiceOutputEmpty` and no result. Rejected: an empty list meaning that nothing runs, which would mark every package as not in use.
- **Strict checks:** service names follow the systemd rules for unit names and end in `.service` (R52), programs are absolute paths without spaces, and package names follow the Debian rules (R51). An invalid line gets `HeadStartServiceLineInvalid` with its line number, like the dpkg package list; the caller decides with `-ErrorAction`.

## Debian collector

- **Two ssh calls:** `Get-HeadStartDebianPackage` reads the package list (`DpkgPackages`) and the running services (`RunningServices`) in two separate calls. Rejected: one combined call, where a failing `systemctl` would also lose the package list.
- **Package list required:** when the list cannot be read, has an invalid line or is empty, the host gets no packages and the error `HeadStartCollectFailed`. Rejected: keeping the valid lines with a warning, because a missing package could hide a vulnerability while the host looks fully scanned. dpkg itself never writes an invalid line, so one means something is wrong on the host.
- **Running services optional:** when the service list cannot be read or the host does not run systemd (such as a plain container), every package gets `Running` `Unknown` and one warning names the host and the reason. Never `No`: a missing answer does not mean nothing runs.
- **Which programs:** the remote script takes the program from each running service's `ExecStart` and asks `dpkg-query -S` which package owns it, also under the other path when `/usr` is merged with `/` (`/lib/systemd/...` and `/usr/lib/systemd/...`). Rejected: `/proc/<pid>/exe`, which an account without administrator rights cannot read for other users' processes.
- **Known limit:** only the package of the program itself gets `Yes`. A library a service loads, such as `libssl3`, gets `No`.

## Choosing the collector

- **Alternatives:** an `if` or `switch` on the operating system where the packages are needed; one collector that handles every operating system; a table from operating system to collector.
- **Choice:** the last one. `Invoke-HeadStartHostCollection` looks up the `Os` of the host in a table (`debian` and `ubuntu` → `Get-HeadStartDebianPackage`) and calls that function.
- **Why:** each collector only returns `HeadStart.Package` objects, so the rest of HeadStart does not know where they come from. A new operating system needs a new collector and one line in the table; no existing collector changes.
- **Result per host:** a hashtable with `Host` and `Packages`. Rejected: one output stream with hosts and packages mixed, split again by type afterwards (easy to get wrong); a new standard object only for this pair.
- **Failure is a status:** a collector error, or an `Os` without a collector, gives a new host with status `CollectFailed` and the reason, and keeps the operating system fields. The host from the host check is not changed, so earlier results stay as they were.

## Parallel collection

- **Alternatives:** one host after the other; a thread job per host (`Start-ThreadJob`); `ForEach-Object -Parallel`; a runspace pool built by hand.
- **Choice:** `ForEach-Object -Parallel` with `-ThrottleLimit` from `MaxParallelHosts` (default 10, 1 to 64), in `Invoke-HeadStartCollection` (R53).
- **Why:** most of the time of a host goes to waiting for ssh, so hosts that wait at the same time make a large fleet faster. The limit keeps the scanning computer and the network from being flooded. A runspace pool by hand would need much more code for the same result. On the local test containers, where a host takes about half a second, 8 hosts took about 3 seconds both ways: each runspace first loads the module, which costs as much as it saves there.
- **One at a time at 1:** `MaxParallelHosts` 1 runs the hosts in the current runspace. Pester mocks do not reach other runspaces, so all the logic is tested this way; the parallel path is tested with hosts that fail without network.
- **Time limit per host, not per run:** each ssh call has its own `CommandTimeoutSeconds`. `-TimeoutSeconds` of `ForEach-Object` is one limit for all hosts together and would drop the hosts that are still waiting (R53).
- **Same objects:** `-Parallel` passes the objects themselves, not copies (R53), so a package from a runspace still refers to the host object in `Hosts`. Every result is put back in the place of its host, so the order does not depend on which host finishes first.
- **Loading the module:** a new runspace has no HeadStart functions, so it loads the module from its own folder. The runspaces load it one at a time, with a lock on one shared object: once, in a manual test, one of three runspaces that loaded the same files at the same moment failed with "An item with the same key has already been added". It could not be reproduced, but the lock costs only a fraction of a second per runspace.
- **Errors as data:** a stopping error in one runspace only ends that runspace (R53), and `-Parallel` refused `-ErrorAction` in a test. So each runspace returns its error as data, and `Invoke-HeadStartCollection` throws it, which stops the run and the other runspaces. Only an error that is not about one host gets there, such as a missing ssh program.

## Comparing Debian versions

- **Alternatives:** compare versions as text or as `[version]`; ask `dpkg --compare-versions` on the host; compare in PowerShell by the rules of Debian Policy.
- **Choice:** `Compare-HeadStartDebianVersion` follows Debian Policy 5.6.12 (R51): epoch as a number, then upstream version, then revision (after the last hyphen); in each, parts without digits (`~` first, then the end, then letters, then other characters) and parts with digits (as numbers) in turn.
- **Why:** text puts `1.10` before `1.9`, and `[version]` cannot read `2.36-9+deb12u4` or `1.0~rc1`. Asking the host would send a value from OSV into a command on the host, and HeadStart only runs fixed commands there. Numbers are compared without their leading zeros, first by length, so a number of any length works.
- **Checked against dpkg:** 32 pairs in the tests, both ways round, and 600 random pairs of real version numbers from the saved package lists and an OSV record all give the same result as `dpkg --compare-versions` on Debian 12.
- **Strict input:** a version with an empty epoch, upstream version or revision (`:1.0`, `-1`, `1.0-`) is refused, as dpkg does.

## Lookup keys

- **Alternatives:** one lookup per package on each host; one lookup per binary package; one lookup per unique combination of ecosystem, source package and source version.
- **Choice:** the last one. `Group-HeadStartPackageVersion` returns each combination once, with the packages it covers.
- **Why:** the same version is often installed on many hosts, and several binary packages (`libssl3`, `openssl`) come from one source package, so a version on 1,000 hosts is looked up once. OSV lists Debian and Ubuntu packages by source package and source version (`docs/ANALYSIS.md`); the binary version can differ (`bash` `5.2.15-2+b13` is built from source version `5.2.15-2`). The ecosystem is part of the key, because the same version can be vulnerable on one release and fixed on another.
- **Sorted, ordinal:** the alternatives were no order (the order of the input, which depends on the host list) and a culture-sensitive sort (the language settings of the computer can change the result, R67). Ordinal order compares character by character and is never affected by the culture (R67), so the same packages always give the same keys in the same order, and the same requests to a data source.
- **Packages as references:** each key keeps the package objects themselves, so a result for a key can be linked back to every package and host it covers.
- **Fast enough for a large fleet:** 132,000 packages (132 per host on 1,000 hosts) take about 2.5 seconds. Reading a key with the indexer instead of `TryGetValue` with `[ref]` made the loop more than twice as fast.
- **A package without an ecosystem is refused:** only a host that passed the check has an ecosystem, and a package that cannot be looked up must never pass unnoticed. Parameter validation stops the call with the reason.

## Asking OSV

- **Alternatives:** one `POST /v1/query` per package version (R15); one `POST /v1/querybatch` with every package version; `querybatch` in batches of at most `OsvBatchSize`.
- **Choice:** the last one, in `Invoke-HeadStartOsvQueryBatch`, through `Invoke-HeadStartApiRequest` with source `OSV` (R16).
- **Why:** one request answers many package versions: the 154 package versions of a Debian 12 and an Ubuntu 24.04 host take one request instead of 154. The OSV documentation gives no maximum number of queries per request (R16); `OsvBatchSize` (default and maximum 1,000) keeps each request and its answer at a known size, so a large fleet never depends on a limit OSV does not promise.
- **No gap between requests:** the OSV documentation states no rate limit, so the minimum gap is 0. A 429 is still handled by the retries.
- **Every page:** OSV splits a result above 1,000 vulnerabilities per query, or 3,000 per request, into pages, and marks a result that continues with a `next_page_token` (R16). HeadStart asks again for those package versions only, with the token, until none is left. Measured: an old Linux kernel version has 12,448 vulnerability IDs in 13 pages.
- **Cached like any request:** the same query always gave the same token in a test, so a follow-up page is saved and read from the cache like the first one. A run with the same package versions within `CacheMaxAgeHours` sent no request: 16 answers in 0.6 seconds instead of 62. The JSON of a request is built from ordered dictionaries (`[ordered]`), because the order of the keys of a normal hashtable is not fixed (R68); otherwise the same request could get another text and another cache file.
- **A failure stays local:** a request that fails, or an answer that is not one result per query, fails only the package versions of that request, with one warning and the reason; the other requests still go out. A result that cannot be read fails only its own package version. The same token twice fails that package version instead of asking for the same page forever.
- **IDs checked:** an ID is put in the address of a later request, so only IDs of letters, digits, `.`, `_` and `-` are accepted. A value from the answer is never repeated in a reason or warning.
- **Empty is not failed:** an answer without vulnerabilities for a package version gives an empty ID list with status `Fresh` or `Stale`; only a missing or unusable answer gives `Failed`.

## OSV records

- **Alternatives:** read the version ranges from the querybatch answer; fetch the full record per ID.
- **Choice:** `Get-HeadStartOsvRecord` fetches the full record of one ID with `GET /v1/vulns/<ID>` (R17), through `Invoke-HeadStartApiRequest`.
- **Why:** querybatch returns only the ID and `modified` of each vulnerability (R16); the fixed version and the CVE are only in the full record. OSV has no request for many records at once. Each record is cached on its own, so a record shared by many package versions is fetched once: 59 records took 28 seconds the first time and 0.3 seconds from the cache.
- **Exactly this record:** the answer is only used when it is a JSON object whose `id` is exactly the ID asked for, also in letter case, because OSV IDs are case-sensitive (R17). The ID itself is checked before it goes into the address.
- **No warning per record:** a failed record is reported in `Status` and `Reason` only. A run can fetch thousands of records; when OSV cannot be reached, `Get-HeadStartOsvRecordSet` reports them in one warning instead of one per record.
- **Lists stay lists:** the JSON of an OSV answer is read with `-NoEnumerate`, so a list with one object is never taken for that object.

## Reading an OSV record

- **Alternatives:** check the version ranges of each record again with the OSV evaluation rules (R13); take OSV's match as given and only read what HeadStart needs.
- **Choice:** `ConvertFrom-HeadStartOsvRecord` takes OSV's match as given. It reads the CVE IDs from the record ID, `aliases` and `upstream`, and the fixed version: the lowest `fixed` event above the installed version in the `ECOSYSTEM` ranges of the entries for exactly this ecosystem and package name.
- **Why trust the match:** OSV returned the record because it affects the installed version, and a second check could never turn it into "not affected": missing or unclear data is never safe. On the 52 saved package and record pairs of a Debian 12 and an Ubuntu 24.04 host, the ranges agree with OSV every time.
- **Which CVEs:** `aliases` are the same vulnerability and `upstream` the vulnerabilities an advisory such as a DLA or USN is about; `related` are other vulnerabilities and are not read (R13). Only text that is exactly a CVE ID counts, so `DEBIAN-CVE-…` and `UBUNTU-CVE-…` are not taken for one. A record without a CVE, such as a regression update, gives an empty list and stays a result.
- **Which fixed version:** the exact ecosystem, because one record holds a different fix per release (`Ubuntu:24.04:LTS` and `Ubuntu:26.04:LTS` in USN-9444-1), and fixes for `Ubuntu:Pro:…` are not in a normal Ubuntu repository. Only `ECOSYSTEM` ranges hold package versions (`GIT` ranges hold commits), and `last_affected` or `limit` is not a fix. A fixed version that is not newer than the installed one belongs to an earlier range. Without a usable fixed version the result says no fix is known.
- **Debian's rating "unimportant" is not used:** Debian marks some CVEs this way, and OSV passes it on in `ecosystem_specific`. It mostly means that the problem does not affect the Debian package in practice, but also that a package gets no security support (R83). HeadStart reports these CVEs like any other, because leaving them out could hide a real problem. Known limit: the report can name a CVE that does not matter on Debian, such as CVE-2026-123158 in `openssh`, which needs another C library than the one Debian uses. In the scan of the test hosts, 55 of the 380 Debian records had this rating.
- **Debian and Ubuntu only:** the versions are compared with `Compare-HeadStartDebianVersion`, so another ecosystem is refused instead of compared by the wrong rules.

## Matching packages with OSV

- **Three states:** every package version is vulnerable (findings), not vulnerable (no finding: OSV knows the package but lists no record for the version) or not assessed (a `NotAssessed` finding with the reason). An unknown package is never counted as safe.
- **A record that could not be fetched:** OSV did list it for the version, so it becomes a `Vulnerable` finding without a CVE, with the record ID in `OsvIds`. Alternative: `NotAssessed`, which would report a known vulnerability as not assessed. The same goes for a record that names no CVE, such as a regression update; `New-HeadStartFinding` therefore allows a `Vulnerable` finding without a CVE, never without `OsvIds`.
- **One CVE, several records:** a Debian CVE record and a DLA, or an Ubuntu CVE record and a USN, can name the same CVE. They become one finding with all record IDs. Of their fixed versions the highest is kept: installing it closes the CVE according to every record that names a fix. Alternatives: the lowest (a record may still call it vulnerable) or none when they differ (hides a real update). On a Debian 12 and an Ubuntu 24.04 host, 30 of 261 CVEs came from more than one record, all with the same fixed version.
- **State of OSV:** set by the answers that were used. A version that failed gets a `NotAssessed` finding with the reason, so the source is not also marked `Stale` for it; `Stale` keeps one meaning: an older saved answer was used.
- **Lab run:** two Debian 12 lab hosts, 243 packages: 968 `Vulnerable` findings (136 with a fixed version) and 56 `NotAssessed`, in 65 seconds; 5 seconds the second time, from the cache.

## Fetching many OSV records

- **Alternatives:** one record at a time; one `ForEach-Object -Parallel` iteration per ID; a fixed number of workers that share one queue of IDs.
- **Choice:** `Get-HeadStartOsvRecordSet` starts `OsvMaxParallelRequests` workers (default 8, 1 to 32); each takes IDs from one `ConcurrentQueue` until it is empty (R69). With 1 it fetches one record at a time in the current runspace. Each runspace loads the module one at a time, with the same lock as the parallel collection.
- **Why parallel:** an old Linux kernel version has more than 12,000 records, and each is its own request. On the test network a new connection took about 0.4 to 1.3 seconds; one at a time that is hours.
- **Why a queue:** starting a `-Parallel` script block cost about 20 ms on the test machine, so one per ID would cost minutes on 12,000 records. A worker that waits for a slow connection does not hold the other IDs back: the other workers keep taking them from the queue. Each worker sends every result on at once, so the progress bar still counts per record (R53). Measured on the test network with 8 workers: 200 new records in 36 seconds (180 ms each), against 470 ms each with one iteration per ID and 1,288 ms each one at a time. Loading the module in 8 runspaces costs about 7 seconds once per run.
- **One warning, not thousands:** the warnings of each request are not passed on. One warning counts the failed records, with the first ID and reason, and one the records from older saved answers, with the oldest time. Of the errors, the first of each kind is shown and a warning counts the rest.
- **Each ID once:** IDs are compared exactly, letter case included, because OSV IDs are case-sensitive (R17).

## Does OSV know the package?

- **Alternatives:** treat every package version without a match as not vulnerable; ask OSV again without the version; keep a list of packages OSV covers.
- **Choice:** ask again without the version, with `Invoke-HeadStartOsvQueryBatch -WithoutVersion`, only for the package versions that got no match.
- **Why:** an empty answer for a version does not say whether OSV looked at the package at all. Without the version, OSV lists every record of the package in its ecosystem, so an empty answer means OSV has no record of it. Measured on a Debian 12 and an Ubuntu 24.04 host: 102 of 154 package versions had no match; asked without the version, 39 of them have records in OSV and 63 have none (for example `adduser` and `base-files` on Debian 12). A list of covered packages would go out of date; the extra request is one batch (3.4 seconds for both steps together, then cached).
- **Limit:** no record can also mean the package never had a vulnerability. OSV cannot tell the two apart, so a package without a record is never reported as safe.
- **One ID is enough:** without the version, a key with an ID needs no next page. A page without IDs can still carry a token when the whole request passes the page limit (R16), so that key is asked again.

## Choosing one CVSS score

- **Alternatives for the order:** the newest CVSS version first; a `Primary` source first, whatever the version; the highest score of all.
- **Choice:** `ConvertFrom-HeadStartNvdCve` takes the version first: 3.1, then 3.0, then 4.0, then 2.0. Within that version a `Primary` score comes before a `Secondary` one (R18). When the chosen score is `Secondary` and a `Primary` source scored an older version, that score is returned too, so both can be shown.
- **Why the version first:** most scored CVEs have a v3.1 score (634 of 700 in `docs/ANALYSIS.md`), so the scores of different CVEs stay on one scale. v4.0 comes after v3.0 because the two versions give different numbers for the same CVE. The highest score of all would let one outlier decide. On a real CVE on the test hosts (CVE-2016-2781), the newest version is a `Secondary` 4.6 (v3.1) and the `Primary` one an older 6.5 (v3.0); both are kept, so neither is hidden.
- **Several scores of one type in one version:** the highest is taken. It never understates the risk, and the result does not depend on the order of the NVD answer, which the documentation does not promise. Seen in 1 of 203 probed CVEs (7.0 and 7.1).
- **No score is `$null`:** a CVE the NVD has not scored (70 of the 100 newest kernel CVEs probed) gets no score, never 0.
- **Strict reading:** only the four `cvssMetricV…` lists are read; other metrics, such as SSVC, are not. An entry is skipped when its source type is not exactly `Primary` or `Secondary`, its `cvssData` version does not match its list, or its base score is not a number from 0 to 10.

## Asking the NVD

- **Alternatives:** one request per CVE (`cveIds` with one ID); requests of up to 100 CVE IDs.
- **Choice:** `Get-HeadStartNvdCvss` sends up to `NvdBatchSize` IDs per request (default and maximum 100, the limit of `cveIds`, R18), through `Invoke-HeadStartApiRequest` with source `NVD`.
- **Why:** without an API key the NVD allows one request every 6 seconds (R19). 1,761 CVEs one by one take about three hours; in requests of 100 they take 18 requests. Measured: 253 real CVEs in 3 requests, 13 seconds without a key, and no time at all the second run, from the cache. One page holds up to 2,000 CVEs (R18), so 100 IDs always fit in one answer.
- **Sorted, each once:** the IDs are sorted in ordinal order, so the same CVEs always give the same requests and the cache can answer them. Known limit: one new CVE moves the IDs after it to another request, so those requests are asked again once.
- **No score is not a failure:** a CVE the NVD does not know is simply missing from the answer (HTTP 200, seen in a probe), and a CVE without a score has no metrics. Both get no score with the status of the answer. Only a request without an answer, or an answer that cannot be read, gives `Failed` with the reason, so a lost answer never looks like "no score".
- **The whole answer or nothing:** when any part of an answer is not in the documented form, the whole answer is not used. A CVE whose entry cannot be read would otherwise look like a CVE the NVD does not know. An answer whose `totalResults` is larger than its list holds only part of the result and is refused for the same reason.
- **The API key:** it stays a `SecureString` until the `apiKey` header is built (R19), and a test checks that it appears in no warning, error or verbose message. The cache key and the cache file never hold headers, so a run with a key and one without share the same saved answers.

## The CISA KEV catalog

- **Alternatives:** the KEV fields that the NVD adds to a CVE on the catalog (`cisaExploitAdd`, R18); the catalog file of CISA itself (R70).
- **Choice:** `Get-HeadStartKevCatalog` downloads the JSON file of CISA in one request through the cache and keeps only the CVE IDs, in a `HashSet`.
- **Why:** the catalog is the source itself, so a CVE whose NVD score could not be fetched can still be checked against KEV. The file holds the whole catalog (1,825 CVEs, 1.9 MB, measured), so one request a day is enough, and looking up a CVE in the set takes the same time however large it is.
- **The whole catalog or nothing:** every entry needs a `cveID` in the form of the CISA schema (R71). One entry that cannot be read makes the whole catalog unusable, because its CVE would otherwise look "not on KEV". A catalog that cannot be downloaded or read gives `$null`, never an empty set, so no CVE is counted as "not exploited" without proof.

## Ranking factors

- **Alternatives:** each factor takes only its own values (`-Cvss`, `-AssumedCvss`); every factor takes the same two objects, the finding and the settings.
- **Choice:** the second. `Get-HeadStartSeverityFactor -Finding -Config` returns a number from 0 to 1, and reads the fields it needs itself.
- **Why:** every factor is called the same way, so another factor is one new function with the same parameters, and a factor that later needs another field does not change how it is called. The factories already check the objects. Only `OnKev` and `Running` are checked again by the factor that uses them, because a field can be changed after the object was made and the factor must not guess.
- **No CVSS score is not safe:** a finding without a score gets `AssumedCvss` (default 7.0, the median of the scored CVEs measured), never 0 and never 10. CVSS 0.0 is a real score and stays 0.
- **KEV unknown is not safe:** `Get-HeadStartKevFactor` gives 1 for a CVE on the CISA KEV catalog, 0 for one not on it, and 0.5 when that is not known (the catalog could not be read, or the finding has no CVE), never 0.
- **Running unknown is not safe:** `Get-HeadStartUsageFactor` gives 1 for a package that runs a service, 0 for one that does not, and 0.5 when that is not known (the host gave no list of services), never 0. A library that a service loads has `Running` `No`, so it gets 0; its CVSS score and KEV status still count.
- **A factor that needs no setting:** `Get-HeadStartKevFactor` and `Get-HeadStartUsageFactor` still take `-Config`, so every factor is called the same way. PSScriptAnalyzer warns about the unused parameter (`PSReviewUnusedParameter`); that rule is suppressed for `Config` in these two functions only, with a justification (R1). Rejected: no `-Config` on these factors (the factors would no longer be called the same way); a new setting for the value of "unknown" (a setting nobody asked for, only to use the parameter).
- **Exact division:** the score is divided by 10 as a `decimal`. In a `double`, 4.6 / 10 gives 0.45999999999999996; a CVSS score has one decimal, so the decimal division is exact.

## Score

- **Alternatives:** the CVSS score alone; a weighted average of severity, active exploitation and usage.
- **Choice:** the weighted average, from 0 to 100: `100 × (wS·S + wK·K + wU·U) / (wS + wK + wU)`, with S, K and U the severity, KEV and usage factors. The weights are the settings `ScoreWeightSeverity` (0.5), `ScoreWeightKev` (0.3) and `ScoreWeightUsage` (0.2).
- **Why:** the CVSS score says how bad a vulnerability can be, not whether it is being exploited or whether the software runs here. Severity counts for half and the other two together for the other half, so no factor decides the order alone. The score only sets the order: no finding is left out because of a low score.
- **Checked by hand**, with the default weights:

| Finding | S | K | U | Score |
| --- | --- | --- | --- | --- |
| CVSS 7.8, on KEV, not known whether it runs a service | 0.78 | 1 | 0.5 | 39 + 30 + 10 = 79.0 |
| CVSS 7.5, not on KEV, runs a service | 0.75 | 0 | 1 | 37.5 + 0 + 20 = 57.5 |
| not scored, not on KEV, does not run a service | 0.70 | 0 | 0 | 35 + 0 + 0 = 35.0 |

- **Divided by the sum of the weights:** the score stays from 0 to 100 for every choice of weights, and only their proportion counts. Rejected: whole numbers that must add up to 100, where changing one weight means changing the others too. Weights that are all 0 are refused when the settings are read.
- **Rounding:** one decimal, halfway is rounded up, so a score can be recalculated by hand. The sum is calculated as a `decimal`: with weights 0.35, 0.35 and 0.3, a score of exactly 34.95 becomes 34.949999999999996 in a `double` and would be rounded down.

## Score explanation

- **Alternatives:** one function that returns the score and its text; two functions.
- **Choice:** two. `Get-HeadStartScore` returns only the number, `Get-HeadStartScoreExplanation` only the text.
- **Why:** the formula can be read and tested without any text, and a change to a sentence cannot change a score.
- **The NVD result is an input:** why a CVE has no score, and whether a score comes from a secondary source, is in the result of `Get-HeadStartNvdCvss`, not on the finding. The text is the only place that shows it. The result of another CVE, or one with another score than the finding, is refused, because it would give a wrong reason.
- **Missing data is named:** "Not scored: …, ranked as CVSS 7.0." with the reason, "KEV not checked (counts half)." and "Not known whether the package runs a service (counts half).".
- **Not on KEV:** the text says only "Not on the CISA KEV catalog.". Rejected: adding "no known exploitation", because a CVE can be exploited without being on the catalog.
- **Numbers:** always with a point, also on a computer that uses a comma, so the text is the same everywhere.

## Enriching the findings

- **Alternatives:** fill in the empty fields of the findings; make a new finding for each one.
- **Choice:** new findings, made with `New-HeadStartFinding`. `Invoke-HeadStartEnrichment` does not change the findings it was given.
- **Why:** the factory checks every value again, such as a CVSS score together with its version and a score together with its explanation. A field that is set directly skips those checks.
- **Every CVE once:** the CVEs of all hosts are collected first, so a CVE on fifty hosts is one lookup. The score is made per finding, because the same CVE can be in a running service on one host and not on another.
- **A source that fails does not stop the run:** the finding still gets a score, with the assumed CVSS score and KEV counting half, and the explanation says what is missing. `Sources` gives the state of both sources.
- **Speed:** 100,000 findings with 2,000 CVEs take 72 seconds without the lookups, 0.7 ms each. Rejected: reusing the score of a finding with the same CVE and `Running`, which is faster but gives wrong scores once a factor uses another field.

## Ranking the findings

- **Alternatives:** `Sort-Object` on the score and the other fields; one text per finding that sorts in the right order.
- **Choice:** the second. `Get-HeadStartRanking` joins the score, CVE ID, source package, host address and port of a finding into one text with tabs, as the lookup keys do, and sorts those texts in ordinal order.
- **Why:** `Sort-Object` follows the language settings of the computer: in Danish, `aalib` comes after `zlib`. Ordinal order is never affected by them (R67), so the same scan gives the same order on every computer.
- **Same score:** CVE ID, source package, host address and port decide, in that order. Findings that are equal in all of that keep the order they were given in.
- **Numbers as text:** they get a fixed width, because `9.5` would otherwise come after `10.5`.
- **Not assessed is not hidden:** these findings come after the scored ones instead of being left out.
- **A Vulnerable finding without a score is refused:** at the end of the list it would look like the least urgent one.
- **Speed:** ranking 100,000 findings takes about 4 seconds.

## The action list

- **Alternatives for the target version:** the lowest fixed version (closes only some of the CVEs); the highest as text (`deb12u9` would come after `deb12u10`); the highest by the version rules of Debian.
- **Choice:** the last one. `Get-HeadStartActionList` compares the different fixed versions of a group with `Compare-HeadStartDebianVersion` and takes the highest.
- **Why:** a later version of a package also holds the earlier fixes, so one update closes every CVE in the action.
- **One list, ranked by the same score:** an action has the highest score of its findings, so the most urgent finding decides where the update comes. Rejected: the sum of the scores, where many small problems would come before one that is actively exploited.
- **Same score:** the action for the most hosts comes first, because one decision then solves the problem in more places. After that the source package, ecosystem and type decide, so the order is always the same. The actions are sorted in the same way as the findings, with one text per action in ordinal order.
- **Not assessed is no action:** without a known vulnerability there is nothing to update. These findings stay in the list of findings.
- **Speed:** 100,000 findings on 50 hosts give 400 actions in about 6 seconds. Each different fixed version is compared once per group, not once per finding.

## Finding rows

- **Alternatives:** every output format picks its own fields from the finding; one function that turns a finding into a flat row.
- **Choice:** the second, `ConvertTo-HeadStartFindingRow`.
- **Why:** the choice of fields, their order and the notation of numbers exist only once, so two formats cannot show the same finding differently.
- **Only text:** a number would be written with a comma or a point depending on the computer. The function writes numbers itself, always with a point.
- **Unknown is empty:** a missing CVSS score is an empty field, while a real score of 0 is `0.0`.
- **Not escaped:** how text is made safe depends on the format (HTML and CSV have different rules), so the row keeps the original text.
- **No user name:** the SSH user is not needed to fix a vulnerability, so it is not shown.

## Report files

- **Alternatives:** every exporter writes its own file; one shared function that writes the text.
- **Choice:** the second. An `Export-` function makes the text of its format and `Save-HeadStartReport` writes it.
- **Why:** the file name, the folder and the errors are the same for every format, so a new format only has to make its text.
- **Never a half report:** the text goes to a temporary file that gets its final name when it is complete. A file that stops halfway would look like a shorter list of vulnerabilities.

## CSV report

- **Alternatives:** build the lines by hand; `Export-Csv`, which writes the file itself (R73); `ConvertTo-Csv`, which returns the lines as text (R78).
- **Choice:** `ConvertTo-Csv` with every field between double quotes, so `Save-HeadStartReport` can write the file.
- **Why:** it applies the CSV rules for quotes, delimiters and line breaks inside a field.
- **Formulas:** a spreadsheet runs a field that starts with a character such as `=`, `+`, `-` or `@` as a formula. Such a field gets a single quote in front of it (R72). It is checked on every field, so a new field is protected too. Rejected: a tab in front of it, which is invisible to the reader. Limit: Excel may drop the protection when the file is saved and opened again (R72).
- **Delimiter:** `,` by default; the setting `CsvDelimiter` can be `;`, for Excel with Belgian or Dutch regional settings.
- **Speed:** 100,000 findings take about 7 seconds and give a file of about 21 MB.

## HTML summary

- **Alternatives for the tables:** build every row by hand; a template with placeholders; `ConvertTo-Html -Fragment`.
- **Choice:** `ConvertTo-Html -Fragment` for tables (R74) and `HtmlEncode` for text outside a table (R75).
- **Why:** `ConvertTo-Html` encodes the value of every cell itself, so escaping cannot be forgotten for one field. Its documentation does not mention this, so a test checks it. It does not encode column names, so those are always fixed text.
- **Nothing found is not safe:** when no package could be checked, the summary says that nothing is known. Otherwise it says how many packages were checked. Hosts that were not scanned are named in the first sentence.
- **Unique vulnerabilities:** one CVE on 500 hosts counts as one, because it is one problem to solve. The number of hosts is shown next to it.
- **Age from the start of the run:** counting from the current time would change the text each time it is made from the same run.
- **Actively exploited and no patch yet:** the summary names these vulnerabilities, because the first update to install does not solve them and they can be the most urgent problem. The hosts are counted from the findings: an action counts every host with any vulnerability without a fix in that package, which can be more. All of them are named, so the sentence is long when there are many.

## HTML action list

- **Alternatives:** a table with one row per action; a numbered list with one item per action.
- **Choice:** the numbered list, with the hosts and the vulnerabilities in `<details>` elements that open with a click (R76).
- **Why:** one action can hold hundreds of hosts and CVEs. In a table cell they push all other actions off the screen. `<details>` works without a script, so the page needs none.
- **One place for encoding:** every text goes through one script block that encodes it and puts the tags around it.
- **"No patch yet" only for a CVE:** a vulnerability without a CVE may have a record that could not be fetched, so the text is "No fix known".
- **Always the port:** two hosts can have the same address with another port.
- **Size:** 1,000 actions with 200 hosts and 20 CVEs each take about 1 second and 5 MB.

## HTML report

- **Alternatives:** a page that loads its style and scripts from the internet; a folder with several files; one file with everything in it.
- **Choice:** one file with its own style and no script.
- **Why:** it opens offline and can be sent as one attachment. A report about vulnerable servers should not contact other servers.
- **Two protections against text from a host:** all text is encoded, and a Content-Security-Policy in the page tells the browser to load and run nothing except the style of the page (R77). If encoding were ever forgotten somewhere, a script would still not run.
- **Same input, same report:** nothing in the page depends on the current time or the language settings. A test compares the report of a fixed run result with a saved file.
- **Same fields as the CSV report:** the table uses the same finding rows.
- **Size:** measured with a table of 1,000, 10,000 and 100,000 findings: 0.4, 3.6 and 36 MB. Chrome opens the first two in under 3 seconds and the last in about 44 seconds.
- **At most 10,000 rows (`HtmlMaxFindings`):** the table shows the most urgent findings, and the page says how many there are and that the CSV report has all of them. Rejected: every finding, which makes the page of a large run too slow to use; a table with pages, which needs a script. Limit: packages that could not be checked are ranked last, so they are left out first; the summary still counts them.

## HTTP requests

- **Alternatives:** `Invoke-RestMethod`; `Invoke-WebRequest` with its own retries (`-MaximumRetryCount`, `-RetryIntervalSec`); `Invoke-WebRequest` with one attempt per call and a retry loop in HeadStart.
- **Choice:** the last one. `Invoke-HeadStartHttpRequest` is the only function that sends an HTTP request. It calls `Invoke-WebRequest` once per attempt with `-SkipHttpErrorCheck`, so a 4xx or 5xx answer comes back as a response with its status and headers, and decides itself whether to try again (R59).
- **Why not `Invoke-RestMethod`:** it turns a JSON body into objects at once. The body is returned as text, so it can be stored as it arrived.
- **Why not the built-in retries:** they retry every status from 400 to 599 and 304 (R59), also a 404 that will never change, and they wait as long as a 429's `Retry-After` asks, without an upper limit. A retry loop in HeadStart only retries what can pass (429, 500, 502, 503, 504, a time-out, a failed connection), stops when the wait would be too long, writes a verbose message per failed attempt, and can be tested: `Invoke-WebRequest` and `Start-Sleep` are mocked, so every case runs without network and without waiting.
- **Time limit:** `-ConnectionTimeoutSeconds` limits the whole request until the answer arrives, and `-OperationTimeoutSeconds` a pause while the body is read (R59); both get `HttpTimeoutSeconds`. A test against a local server that never answered stopped after exactly the limit. A host name lookup can take up to 15 seconds whatever the limit (R59).
- **No redirects:** on a redirect, `Invoke-WebRequest` only removes the `Authorization` header (R59); any other header, such as an API key, would go along to the new address. With `-MaximumRedirection 0` a redirect is an error, and the address in the settings has to be corrected.
- **No debug output:** with the debug preference on, `Invoke-WebRequest` writes every request header to the debug stream, an API key included (seen in a test against a real API). HeadStart calls it with `-Debug:$false`.
- **One error per failure, with its own ID:** `HeadStartHttpRateLimited`, `HeadStartHttpServerError`, `HeadStartHttpTimedOut`, `HeadStartHttpConnectFailed` and `HeadStartHttpRequestFailed`, like the ssh errors. The caller can tell a source that is unreachable for now from a request that is wrong. Any other exception is not an HTTP problem and is passed on.

## Waiting before the next attempt

- **Alternatives:** the same wait after every failed attempt; a wait that doubles with every attempt; the wait the server asks for in `Retry-After`.
- **Choice:** `Get-HeadStartRetryDelay` uses the `Retry-After` value when it is valid, and otherwise a wait that doubles with every attempt, from a first delay up to a longest wait.
- **Why:** the server knows best when it can answer again, so its value comes first. Without one, a doubling wait gives a busy server more and more room, instead of asking again at the same pace.
- **The server asks too long:** when `Retry-After` is longer than the longest wait, nothing is returned, so the caller stops instead of waiting that long. Asking again earlier is pointless, because the server said it will not answer before then. A doubling wait is only cut to the longest wait, because there the wait is our own choice.
- **Every format:** `Retry-After` is a number of seconds or an HTTP date in one of three formats, and a client must accept all three (R54). A date without a time zone (asctime) is read as UTC, not as the local time of the scanning computer (R56, R58). A two-digit year is read as at most 50 years ahead, as R54 asks; .NET's own rule would read `60` as 1960 (R57).
- **Rounded up:** a part of a second is rounded up, so the next request never comes before the time the server asked for.
- **Invalid value:** a value that is not a whole number of `0` to `9` or a valid date, such as `-5`, `1.5` or a date with a wrong weekday, is treated as no value. The value comes from the server, so the verbose message does not repeat it.

## Staying under a rate limit

- **Alternatives:** send requests as fast as possible and rely on the retries after HTTP 429; a sliding window (up to N requests in any period, then wait); a fixed minimum gap between two requests to the same source.
- **Choice:** the last one. `Wait-HeadStartRateLimit` waits until the gap since the last request to the source has passed: a limit of 5 requests per 30 seconds becomes one request every 6000 milliseconds.
- **Why:** relying on HTTP 429 means hitting the limit on purpose, and a source may answer that with longer blocks. A sliding window allows a short burst but gives the same number of requests over time, with more code: it has to keep the time of every recent request instead of only the last one.
- **Counted from the moment the request could go:** after a wait, the next gap starts at the end of that wait, not at the moment of the call, so two requests are never closer than the gap.
- **Never longer than the gap:** when the clock of the computer is set back, the last moment lies in the future; the wait is then cut to the gap itself instead of waiting for the clock to catch up.
- **State in the module:** the last moment per source is kept in one dictionary in the module, so the callers do not have to pass it around. Source names ignore case.

## Cache file names

- **Alternatives:** one file per source with all answers; a file name made from the request itself (address and body with unsafe characters replaced); a file name that is a hash of the request.
- **Choice:** one JSON file per answer in `<CachePath>/<Source>/`, named after the SHA-256 hash of the method, the address (query included) and the body, as 64 lowercase hex characters (R60, R61).
- **Why:** one file per answer is written and replaced on its own, so one broken file costs one answer, not the whole cache. A name made from the request can be too long for the file system, needs every unsafe character replaced, and two requests could end up with the same name. A hash is always 64 characters, uses only `0-9a-f`, and two different requests practically never share it.
- **Same request, same file:** the method is written in uppercase and the host name in lowercase before hashing, because HTTP ignores their case.
- **Source name checked:** only 1 to 32 letters and digits, so `..` or a slash can never lead outside the cache folder.

## Saving a cache file

- **Alternatives:** write the cache file directly; write a temporary file in the same folder and rename it to the real name; store the cache in SQLite or as CliXml.
- **Choice:** a temporary file with a unique name, then `File.Move` with `overwrite` to the real name (R62). The file is plain JSON with `RetrievedAt` and `Content`.
- **Why:** a run that stops while writing directly leaves a half-written file under the real name, which would be read later as a broken answer. With a temporary file, the earlier answer stays untouched until the new one is complete. The unique name keeps two runs that save the same answer from writing into one temporary file. JSON can be read in any editor and needs no extra module; SQLite needs one, and CliXml stores PowerShell type data that the answer does not need.
- **Only the answer and its time:** request headers, such as an API key, are never saved.
- **A failed write does not stop the run:** the cache saves time, but HeadStart works without it. The function writes `HeadStartCacheWriteFailed`, removes its temporary file and returns.

## Reading a cache file

- **Alternatives:** return only fresh answers; delete answers older than the maximum age; return every answer with its age and whether it is fresh.
- **Choice:** the last one. `Get-HeadStartCacheEntry` returns `Content`, `RetrievedAt`, `Age` and `IsFresh`; the caller decides what to do with an old answer.
- **Why:** an old answer is still better than none when a data source cannot be reached, as long as the report shows how old it is. Deleting it would throw that fallback away.
- **One maximum age (`CacheMaxAgeHours`, default 24):** vulnerability data changes daily, so an answer from yesterday is still useful, and one setting is simpler than one per source.
- **A damaged file is treated as missing, with a warning:** the run goes on, asks the source again and the new answer replaces the file. The check is strict (a JSON object, `Content` text, `RetrievedAt` an ISO 8601 time with a time zone), because a time without a time zone could be hours off. The warning names the reason but never quotes the file, which could hold a large answer.
- **A time in the future is never fresh:** the clock was set back after the answer was saved, so its real age is unknown; the answer is asked again.
- **Times read as text:** `ConvertFrom-Json` turns date strings into dates by itself; `-DateKind String` keeps them as text (R63), so the format and the time zone can be checked with `TryParseExact` (R55, R56).

## One request through the cache

- **Alternatives:** every data source function uses the cache, the rate limit and the request functions itself; one function that does all of it for every source.
- **Choice:** `Invoke-HeadStartApiRequest` does it for every source. A data source function only builds its request and reads the answer.
- **Why:** the order (cache, rate limit, request, save, fallback) is then written and tested once. A new data source cannot forget a step, and the existing ones do not change when one is added.
- **An old answer only when the source cannot be reached:** after a time-out, a failed connection, or HTTP 429 or a server error after the last attempt. A source that refuses the request (another status, a redirect) gets no old answer: the request itself is wrong, and an old answer would hide that. The warning says which source failed, why, and from when the saved answer is, so the run shows that its data may be old.
- **The settings as parameters:** like the other functions, it takes the settings it needs one by one, not the whole configuration, so each test only sets what the function uses.
- **The error stream merged (`2>&1`), not `-ErrorVariable`:** a test against a real unreachable address showed that `-ErrorVariable` also holds the errors that `Invoke-HeadStartHttpRequest` caught itself (one per failed attempt). A time-out followed by a successful retry would then look like a failure. With `2>&1` only the error the request function wrote is seen. `-ErrorAction Continue` keeps a caller with `$ErrorActionPreference = 'Stop'` from turning that error into an exception before it is read.
- **The answer is returned even when the cache cannot be written:** the cache error is passed on, but the answer is valid.

## The NVD API key

- **Alternatives:** the key in the configuration file; the key in an environment variable; the key from a SecretManagement vault with `Get-Secret`.
- **Choice:** `Get-Secret` by secret name only (`NvdApiKeySecretName`), in whichever vault the user registered. The key is optional: without it HeadStart goes on at the lower NVD rate, with one warning.
- **Why:** a key in a file ends up in Git or a backup sooner or later; an environment variable is visible to every process of the user and easily lands in a log. A vault keeps the key encrypted, and `Get-Secret` returns it as a `SecureString`. By name only, the user picks the vault (SecretStore, Windows Credential Manager, a key vault) without a HeadStart setting for it.
- **Two gaps from NVD's own limits:** 5 requests per 30 seconds without a key, 50 with one (R19), so 6000 and 600 milliseconds. They are settings, so a change of NVD's limits needs no code change.
- **No password handling:** HeadStart never asks for the vault password. By default a locked SecretStore vault does ask for it, and a run without a user would wait forever (seen in the integration test). `Get-HeadStartSecret` therefore runs `Get-Secret` in its own runspace without a host: a question is an error at once, and the warning says to unlock the vault before the run. The runspace is in the same process, so a vault the user unlocked in that window can be read (both tried with a real vault). Rejected: telling users to turn the question off in SecretStore (whoever forgets it still has a run that hangs) and a separate `pwsh -NonInteractive` process (an unlocked vault is only unlocked in its own process).
- **One warning, own text:** with no vault registered, `Get-Secret` writes a long warning of its own (seen in a test). It is silenced, and HeadStart writes one warning with the reason and the command to fix it: `Set-Secret -Name <name>`, which asks for the key without showing it (R65).
- **SecretManagement is not required:** it is not in the module manifest, because HeadStart works without a key. A missing module is one of the reasons in the warning.

## Factory functions and ShouldProcess

- **Alternatives:** the verb `New-` with `SupportsShouldProcess`; another verb such as `Initialize-` or `ConvertTo-`; the verb `New-` with the PSScriptAnalyzer rule `PSUseShouldProcessForStateChangingFunctions` suppressed in the function.
- **Choice:** the last one, with a `SuppressMessageAttribute` and a justification in each factory function (R1).
- **Why:** `New-` is the approved verb for creating something, also when it is only an object in memory. The rule asks every `New-` function to support `-WhatIf`, but a factory changes no system state, so `-WhatIf` would only return nothing. The other verbs do not describe what the function does. The suppression applies to this one rule in this one function.
