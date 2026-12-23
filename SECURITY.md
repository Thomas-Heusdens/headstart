# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately through GitHub: on the repository's main page, open the **Security and quality** tab and click **Report a vulnerability**.

Never include real host names, IP addresses, credentials or API keys in a report. Use placeholders such as `host01.example.test` and `192.0.2.10`.

## Security rules

- HeadStart only reads from hosts; it never installs or changes anything on them.
- Scan with an account without administrator rights.
- The host list holds only `Address`, `User` and `Port`, never a password: any other column is refused, and its values are never shown in an error.
- Host addresses and user names are checked strictly before a host object is created, so they can never be read as an ssh option, another user or another port, and never hold spaces, semicolons or line breaks.
- The configuration file never holds secrets: only known settings are accepted, and an error about an unknown setting never shows its value. The file is read as data; a file that runs a command is refused.
- HeadStart logs in to hosts with SSH keys only: ssh runs with `BatchMode=yes`, so it never asks for or uses a password. A host whose key is not yet in `known_hosts`, or whose key has changed, is refused; HeadStart never trusts a host key by itself. This holds as long as the ssh configuration in use (your own, or the file in `SshConfigPath`) does not turn off `StrictHostKeyChecking`: leave that option out.
- Only fixed, read-only commands run on a host, chosen by name; no value from the host list or elsewhere is added to them. The address is passed after `--`, so it can never be read as an ssh option.
- ssh runs without a shell, with each argument passed separately, and with an empty standard input, so it can never wait for typed input. Every ssh call has a time limit (`CommandTimeoutSeconds`); when it is reached, ssh and every process it started are stopped, so a host can never keep a run waiting.
- A host whose package list cannot be read completely gets no packages and an error, so it is never reported as a host without vulnerable software.
- Error text from a host is shortened to one line without control characters before it appears in a message.
- The os-release file of a host is read as text only: it is never run as a script, and variables or commands in it are never expanded. Its `ID` and `ID_LIKE` are only repeated in a message when they have the form the os-release format allows.
- Package names and versions from a host's package list are checked against the Debian rules for names and version numbers, and service names and program paths from its service list against the systemd rules and the form of an absolute path; a line that does not pass is refused, and it only appears in an error as one short line without control characters.
- The log only accepts text messages: an object is refused, so its fields (which could hold a secret) are never written. Each message stays on one line, so outside text cannot add a fake log entry.
- Requests to data sources only go to `https` addresses, and redirects are not followed, so request headers, such as an API key, only reach the address that was given. Header values never appear in an error, a verbose message or the debug output of `Invoke-WebRequest`, which is turned off because it lists every request header.
- Every request to a data source has a time limit per attempt (`HttpTimeoutSeconds`) and a limited number of attempts (`HttpMaxAttempts`), and a source that asks to wait longer than `HttpMaxRetryWaitSeconds` is not waited for, so a data source can never keep a run waiting without end.
- A field in the CSV report that a spreadsheet could run as a formula gets a single quote in front of it, so it is shown as text.
- Text from hosts and data sources is HTML-encoded in the HTML report, so it is shown as text and never run as HTML or a script. The report loads nothing from the internet, and its Content-Security-Policy tells the browser to run no script at all.
- Reports, logs and the cache list host names and vulnerable software, so they are sensitive. `reports/`, `logs/` and `cache/` are excluded from Git.
- The NVD API key is only read from a SecretManagement vault with `Get-Secret`, by the secret name in the settings; the configuration file holds only that name. The key stays a `SecureString` until it is put in the `apiKey` header of an NVD request, and never appears in a warning, an error, a verbose message or the log. HeadStart never asks for, reads or stores the vault password: the key is read where no question can be asked, so a locked vault gives an error, and the user unlocks it before the run. Without a usable key, the run goes on at the lower NVD rate with a warning.
- A data source address in the settings must be an absolute `https` address; any other address stops the run before anything is scanned.
- Vulnerability IDs from an OSV answer are only accepted when they hold letters, digits, `.`, `_` and `-`, so an ID can never change the address of a later request; an ID is checked again before it is put in an address. A record is only used when it is the record of exactly the ID asked for. A value from an answer is never repeated in a message. Each part of a record is checked for the form of the OSV format before it is read; a part in another form is skipped.
- A cache file holds only the answer of a data source and the time it arrived. Request headers, such as an API key, are never saved in it.
