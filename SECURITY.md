# Security policy

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately through GitHub: on the repository's main page, open the **Security and quality** tab and click **Report a vulnerability**.

Never include real host names, IP addresses, credentials or API keys in a report. Use placeholders such as `host01.example.test` and `192.0.2.10`.

## Security rules

- HeadStart only reads from hosts; it never installs or changes anything on them.
- Scan with an account without administrator rights.
- Reports, logs and the cache list host names and vulnerable software, so they are sensitive. `reports/`, `logs/` and `cache/` are excluded from Git.
