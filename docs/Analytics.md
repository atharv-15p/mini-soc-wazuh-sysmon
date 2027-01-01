# Advanced SOC analytics and reporting

Open the incident queue and choose **Open operations analytics**. Compare 7, 28 or 84 UTC calendar days. Switch between daily counts and consecutive seven-day groups. Hover over a bar or focus it with the keyboard to inspect counts. Refresh the page after the next watcher pass to see new data.

![Synthetic analytics dashboard](../assets/screenshots/analytics.png)

[Download a synthetic 28-day PDF](../assets/demo/analytics-sample.pdf). This example uses generated cases. It does not describe a real endpoint.

## Setup

Run these commands in PowerShell 7 from the repository root with Python 3.10 or newer. Install the dependency using the same Python environment as the watcher.

~~~powershell
python -m pip install -r requirements-reports.txt
python scripts/response.py report
Start-Process .\evidence\response\analytics.html
~~~

The report command prints both file paths. It reads the existing case database and refreshes today's PDF. It does not contact Wazuh. To try the separate demo queue, run the following commands.

~~~powershell
python scripts/response.py --demo sync
python scripts/response.py --demo report
Start-Process .\evidence\response-demo\analytics.html
~~~

For automatic updates, enable [continuous monitoring](Continuous-Monitoring.md). When upgrading an existing watcher, run `python scripts/response.py stop`, wait until `python scripts/response.py status` shows stopped, then run `pwsh -NoProfile -File scripts/Monitor.ps1 Enable`. The first pass creates the event time table and fills timestamps for matching Windows alerts still present in the current manager log window.

Each pass refreshes the HTML. The first pass of each UTC date writes a 28-day PDF named `report-YYYY-MM-DD.pdf`. The daily file represents that moment. Later changes appear in HTML. Run the report command to regenerate today's PDF on demand. Missed days are not reconstructed. Reporting errors appear in watcher status and do not stop alert processing. If a PDF is locked, close the viewer and retry.

## Metric definitions

Each window includes today so far and the preceding 6, 27 or 83 UTC dates. The inclusion date is the first open entry in case history. Current priorities and outcomes include changes after opening. Seven-day groups begin at the selected window's first date.

| Metric | Calculation and limits |
|---|---|
| Cases opened | One per ticket, including exercises and local TCP cases. A correlated pair remains two cases. |
| Closed | Cases in the selected opening window with a recorded outcome. Older cases closed during the window are excluded. |
| MTTD | Mean delay from Windows event systemTime to Wazuh alert timestamp. It estimates event processing latency. Attack onset is unknown. |
| MTTR | Mean time from case opening to first recorded manual workflow action, including direct closure. Automatic triage, DE-01 and escalation entries are excluded. |
| Closure | Mean elapsed time from case opening to closure for closed cases. |
| Top sources | Up to five Wazuh rule IDs or the local TCP snapshot, ranked by case count. |
| Intelligence and DE-01 | Distinct cases with a non-exercise indicator match or linked membership event. A single case can contribute to both. |

Each mean shows the eligible sample size. Missing, reversed or future timestamps are excluded. N/A means there are no eligible pairs. Machine clock skew and late collection can affect results. Existing notes are used only to identify automated history entries. Cases from training exercises count toward these metrics, so use them to evaluate this lab workflow.

## Privacy and testing

Reports include aggregate counts and durations. They omit analyst notes, addresses, hashes, event IDs and account names. The files can still reveal activity patterns. Keep all live reports under the ignored evidence folder. Daily snapshots are retained locally until you remove them.

~~~powershell
python -m unittest discover -s tests -p "test_*.py"
~~~

The suite checks UTC boundaries, time precision, eligibility, response attribution, empty windows, export privacy and daily PDF reuse.
