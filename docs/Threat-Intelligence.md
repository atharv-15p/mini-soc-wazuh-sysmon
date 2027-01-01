# Threat intelligence integration

The incident watcher compares indicators locally. It reads the same scoped Wazuh alerts as v1.6 and can also sample public remote IP addresses from established Windows TCP connections. A match is a reason to investigate. It does not establish compromise or block traffic.

## Enable or inspect

Use Python 3.10+ from the repository root. For a first install, complete [continuous monitoring setup](Continuous-Monitoring.md). When upgrading a running v1.6 watcher, run `python scripts/response.py stop`, wait until status shows stopped, then run the following commands.

~~~powershell
python scripts/response.py intel enable
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py intel status
python scripts/response.py status
Start-Process .\evidence\response\index.html
~~~

The first command downloads [IPsum level 3](https://github.com/stamparm/ipsum) and opts into daily downloads and public TCP matching. The watcher checks settings each pass. The intelligence status reports configuration. Watcher status reports the last check. Refresh the local dashboard to see new cases and expand an IOC badge to see the indicator and source.

| Command after `python scripts/response.py` | Effect |
|---|---|
| `intel refresh` | Download once without changing the opt-in flags |
| `intel tcp-off` | Stop TCP sampling and retain the feed for Wazuh |
| `intel disable` | Stop daily downloads and TCP sampling, remove the feed cache and keep local watchlist matching and history |
| `intel enable` | Download again and enable both features |

## Matching policy

- **Lab exercise** matches only `intel.minisoc.test` and retains the original priority.
- **Local watchlist** accepts one exact IP address, ASCII hostname or SHA-256 digest per line in `evidence/response/watchlist.txt`. Use UTF-8. Blank lines and lines starting with # are ignored. One invalid line disables the custom list until corrected. No wildcards or CIDRs.
- **IPsum** level 3 includes addresses listed by at least three contributing blacklists. The watcher checks a local snapshot and never queries a reputation service for an observed address. Feed age is measured from download. After 24 hours the watcher attempts refresh, retrying failures hourly. After 48 hours it excludes the old list. Invalid or undersized downloads do not replace the prior cache.
- **Priority** rises to high on private watchlist or IPsum matches unless already critical. Wazuh rule levels remain intact. High and critical cases follow the existing Windows notification and overdue escalation policy. A private entry takes precedence over IPsum for the same value.

Edit the watchlist locally. This example creates a file only if none exists.

~~~powershell
if (!(Test-Path .\evidence\response\watchlist.txt)) {
    'review.minisoc.test' | Set-Content .\evidence\response\watchlist.txt -Encoding utf8
}
python scripts/response.py intel status
~~~

Use your own trusted indicators and retire outdated entries. Remove the example line after practice. The reserved lab exercise works even with an empty list.

## Collection boundaries

| Source | Inputs | Case handling |
|---|---|---|
| Wazuh alerts from monitored endpoints | Selected Windows DNS, destination IP and SHA-256 fields, Suricata source and destination IPs, DNS name and HTTP hostname where present | Enrich newly imported events only. No historical rescans. |
| Windows TCP snapshot | Established public remote IPs at each watcher pass, normally about 30 seconds apart | Save matched IPs only. One local case per matching IP per UTC day. No synthetic Wazuh rule or level. |

The current Sysmon profile is limited to lab network activity. TCP snapshots extend IP visibility to other applications but can miss brief sessions. They do not inspect packets, identify processes or cover UDP. The collector checks both directions. Public IPs can be shared, reassigned or associated with a hosting provider. Verify timing, asset ownership and independent evidence before responding. Protect the local database and HTML because matched indicators may be sensitive.

## Validation

With the [network profile](Network-Monitoring.md) active and the watcher running, use these reserved names. The Windows resolver may receive the queries.

~~~powershell
foreach ($name in 'intel.minisoc.test.', 'control-intel.minisoc.test.') {
    try { [void][Net.Dns]::GetHostAddresses($name) }
    catch [Net.Sockets.SocketException] {}
}
Start-Sleep -Seconds 40
python scripts/response.py list
~~~

During live validation both queries generated rule 110109. Only the first recorded a lab match. Both retained low priority and were closed as expected after checking their event IDs. The public feed loaded and the TCP snapshot ran. Public IP matching, deduplication, expiry and priority changes were exercised with synthetic fixtures. No connection to a listed host is required.

![Synthetic queue showing one local watchlist hit, one exercise hit and one control](../assets/screenshots/intelligence-demo.png)
