# HeadStart settings. Every setting is optional: one that is left out gets the value shown here.
# Only the settings below are allowed. Never put passwords, API keys or other secrets in this file.
@{
    # SSH port for a host that has no port of its own. A whole number from 1 to 65535.
    DefaultPort                   = 22

    # An ssh configuration file for the scan, for example with a separate key and known_hosts
    # file. ssh then uses this file instead of your own ~/.ssh/config. Absolute or relative to the
    # current location; empty uses your own ssh configuration. HeadStart always sets the port, the
    # user, BatchMode and ConnectTimeout itself.
    SshConfigPath                 = ''

    # Folder for the log files, absolute or relative to the current location. One file per run.
    LogPath                       = 'logs'

    # Lowest level written to the log: Error, Warning, Info or Verbose.
    LogLevel                      = 'Info'

    # Seconds to wait for a host name lookup, for the SSH port check and for an SSH connection.
    # A whole number from 1 to 60.
    ConnectTimeoutSeconds         = 5

    # Seconds one command on a host may take in total, the SSH connection included. When the
    # time is up, the command is stopped and the host gets a status with the reason.
    # A whole number from 5 to 600, and at least ConnectTimeoutSeconds.
    CommandTimeoutSeconds         = 60

    # Number of hosts whose packages are collected at the same time. 1 collects the hosts one
    # after the other. A whole number from 1 to 64.
    MaxParallelHosts              = 10

    # Seconds one attempt of a request to a vulnerability data source may take before it is
    # stopped. A whole number from 1 to 300.
    HttpTimeoutSeconds            = 30

    # Attempts for one request when the source is busy (HTTP 429), has a server error (500,
    # 502, 503, 504), times out or cannot be reached. 1 means no second attempt. A whole number
    # from 1 to 10.
    HttpMaxAttempts               = 4

    # Seconds to wait after the first failed attempt when the source does not say how long; the
    # wait doubles after every next attempt. A whole number from 1 to 60.
    HttpRetryDelaySeconds         = 2

    # Longest wait between two attempts. When a source asks to wait longer (Retry-After), the
    # request stops instead. A whole number from 1 to 3600.
    HttpMaxRetryWaitSeconds       = 120

    # Folder for the saved answers of the vulnerability data sources, one subfolder per source.
    # A relative path is read from the current location.
    CachePath                     = 'cache'

    # Hours a saved answer is used without asking the data source again. An older answer is
    # only used when the source cannot be reached. A whole number from 1 to 720 (30 days).
    CacheMaxAgeHours              = 24

    # Name of the secret that holds the NVD API key, in a vault of
    # Microsoft.PowerShell.SecretManagement. Only the name goes here, never the key itself.
    NvdApiKeySecretName           = 'HeadStart-NvdApiKey'

    # Milliseconds between two NVD requests without an API key. NVD allows 5 requests per
    # 30 seconds without a key: 6000. A whole number from 100 to 60000.
    NvdIntervalMilliseconds       = 6000

    # Milliseconds between two NVD requests with an API key. NVD allows 50 requests per
    # 30 seconds with a key: 600. A whole number from 100 to 60000.
    NvdApiKeyIntervalMilliseconds = 600

    # Address of the NVD API, which gives the CVSS score of each CVE. Only https, without a
    # query; HeadStart adds the path of each request (/rest/json/cves/2.0).
    NvdApiUrl                     = 'https://services.nvd.nist.gov'

    # Most CVE IDs in one request to the NVD. The NVD accepts at most 100. A whole number from
    # 1 to 100.
    NvdBatchSize                  = 100

    # Address of the OSV API, which tells which package versions have a known vulnerability.
    # Only https, without a query; HeadStart adds the path of each request (/v1/querybatch).
    OsvApiUrl                     = 'https://api.osv.dev'

    # Most package versions in one request to OSV. OSV sends large answers in pages, which
    # HeadStart follows. A whole number from 1 to 1000.
    OsvBatchSize                  = 1000

    # Number of OSV records fetched at the same time. OSV gives the details of each
    # vulnerability in its own request. A whole number from 1 to 32; 1 fetches one at a time.
    OsvMaxParallelRequests        = 8

    # Address of the CISA catalog of Known Exploited Vulnerabilities (KEV), as one JSON file.
    # A CVE on it is being exploited. Only https, without a query.
    KevCatalogUrl                 = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

    # The CVSS score used to rank a vulnerability that has none (not scored). The explanation of
    # the finding says when it is used. A number from 0 to 10; 7.0 is the median of the scored
    # CVEs measured.
    AssumedCvss                   = 7.0

    # How much each factor counts in the score, which sets the order of the updates:
    #   Severity: the CVSS score. Kev: actively exploited, on the CISA KEV catalog.
    #   Usage: the package runs a service.
    # Only the proportion counts: 0.5, 0.3 and 0.2 give the same scores as 5, 3 and 2. Each is a
    # number from 0 to 100; 0 leaves the factor out. At least one must be more than 0.
    ScoreWeightSeverity           = 0.5
    ScoreWeightKev                = 0.3
    ScoreWeightUsage              = 0.2

    # Folder for the reports, absolute or relative to the current location. One file per format
    # and per run.
    ReportPath                    = 'reports'

    # Character between the fields of the CSV report: ',' or ';'. Excel with Belgian or Dutch
    # regional settings expects ';'. Numbers always have a point.
    CsvDelimiter                  = ','

    # Most rows in the table with all findings of the HTML report, the most urgent first. The
    # report says so when there are more; the CSV report always has every finding. A whole number
    # from 1 to 100000. A browser opens 10000 rows in seconds, 100000 rows in most of a minute.
    HtmlMaxFindings               = 10000
}
