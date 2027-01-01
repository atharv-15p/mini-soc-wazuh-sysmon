# Unified SOC management dashboard

Open [Anomalies](Anomaly-Detection.md) to check model readiness, compare unusual cases with prior activity and try the synthetic exercise.

Choose [SOAR](SOAR.md) to review automatically prepared evidence, approve isolated exercises, inspect run history and download a run summary.

Open [Threat hunting](Threat-Hunting.md) for field filters, saved queries, an interactive activity timeline and CSV or JSON exports.

Use the [Risk queue](Risk-Scoring.md) to review active investigations in descending risk order. Expand low-risk connection groups to inspect each original case.

The dashboard runs inside the [monitoring watcher](Continuous-Monitoring.md). It reads the same SQLite queue used by the command line. One local workspace brings together monitoring, investigations, indicator matches, ATT&CK context, analytics and reports.

![Dashboard with synthetic data](../assets/screenshots/unified.png)

See the [Case desk](Case-Management.md) for analyst assignments, comments, deadlines and escalation review.

Use [Posture](Posture.md) for reported CVEs, package counts and remediation history.

Use [Compliance](Compliance.md) for the Windows benchmark, configuration drift and CSV reports.

## Open an enabled dashboard

From the repository root, use PowerShell on the Windows laptop.

~~~powershell
python scripts/response.py status
python scripts/response.py dashboard open
~~~

Look for **Dashboard ready**. On first use, [create your administrator account](Access.md). You can also double-click `evidence\response\Launch.html`. Always reopen that file after a watcher restart. The browser address changes. The original Wazuh dashboard remains available for raw event investigation on its existing port.

## Upgrade from v1.9

Keep your existing private evidence folder in place. A fresh ZIP in another directory starts with an empty queue. Install Python 3.10 or later and use the same interpreter for the watcher and reporting dependencies.

~~~powershell
python -m pip install -r requirements-reports.txt
python scripts/response.py dashboard enable
python scripts/response.py stop
python scripts/response.py status
~~~

Wait for **Watcher stopped** if a v1.9 watcher was running. Then start the new version.

~~~powershell
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py status
python scripts/response.py dashboard open
~~~

The existing Windows Startup shortcut launches the watcher at sign-in. The enabled dashboard starts with it. A browser window opens only on demand. Start Docker Desktop for live Wazuh reads. If the watcher is retrying, the dashboard can still show stored history. Check the last successful read in the footer.

## Try it without Docker

Use one terminal to run the demo watcher. It uses the separate response-demo database and synthetic cases.

~~~powershell
python scripts/response.py --demo dashboard enable
python scripts/response.py --demo sync --watch --auto
~~~

In a second terminal at the repository root, run `python scripts/response.py --demo dashboard open`. Stop this exercise with Ctrl+C in the first terminal.

## Investigate a case

1. Open **Overview** and choose a 7, 28 or 84-day window. The trend and priority charts follow this selection. The risk panel shows up to four active investigations across the entire queue.
2. Choose **Incidents**. Search by case number, rule, title, outcome, technique or DE-01. Combine the search with status and priority filters. Select a number or title to review the timeline.
3. Compare the event ID and timestamp with Wazuh. Review indicator matches and any linked account creation case. The **Intelligence** view includes exercise matches. **ATT&CK** links each technique to its cases and official description.
4. Record a decision with a sanitized note. Start an open case with investigating. Close with an outcome when appropriate, or record containment and recovery before closure. These actions update the queue only. They never change endpoint accounts, devices or firewall rules.
5. Check **Analytics** for [timing definitions](Analytics.md). Select **Reports** to download a dated PDF or regenerate today's 28-day snapshot. Browser downloads may end up outside the ignored evidence folder.

The app polls every 30 seconds. It preserves open case forms and focused filters. Use Refresh to update the list immediately. If another session changed a case, close the drawer, refresh and check the latest timeline before retrying.

## Local security and shutdown

The watcher listens only on IPv4 loopback on a port chosen by Windows. Keep Launch.html private. It authorizes first-time administrator setup. Sign in for subsequent visits. See [roles and sessions](Access.md). Writes require a matching browser origin and JSON.

Use a trusted Windows account. Keep browser storage, evidence and incident screenshots private. Do not expose this development server through a proxy or port forwarding.

~~~powershell
python scripts/response.py dashboard disable
python scripts/response.py status
~~~

Disable takes effect on the next pass and leaves monitoring running. Stop the watcher to end the entire session. Restarting invalidates the previous launch key. The original HTML queue and CLI remain available independently.

## Validation

~~~powershell
python -m unittest discover -s tests -p "test_*.py"
~~~

The suite verifies local binding, authorization, origin and host checks, restricted paths, allowed state transitions and PDF access. Browser checks used synthetic data for writes. Live verification read the existing queue, timeline and PDF without editing live case history.
