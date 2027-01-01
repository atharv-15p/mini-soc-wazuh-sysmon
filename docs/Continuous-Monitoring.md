# Automated incident response and continuous monitoring

The [unified dashboard](Dashboard.md) is an optional part of the watcher. It uses the same queue and sign-in shortcut.

The watcher refreshes the [analytics dashboard and daily PDF](Analytics.md) locally. Install the PDF dependency for scheduled exports.

See [threat intelligence](Threat-Intelligence.md) for optional TCP matching and daily feed downloads. With this feature enabled, escalation follows case priority, including high-priority indicator matches regardless of original rule level.

The watcher reads the local Wazuh manager, selects [endpoint alerts](Endpoints.md) for rules 110101–110111 and records a playbook in the [incident queue](Incident-Response.md). The analyst decides what happened, whether to contain it and when to close the case.

## Start and check

Use a Windows account that can run Docker Desktop. Install Python 3.10 or newer with python.exe and pythonw.exe on PATH. Follow the [setup guide](Setup.md) first. Run commands from the repository root in PowerShell 7. Stop an older foreground watcher with Ctrl+C before upgrading.

~~~powershell
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py status
Start-Process .\evidence\response\index.html
~~~

Enable creates a Mini SOC Monitor shortcut in the current user's Startup folder and starts the watcher now. No administrator privileges are required. Keep the repository and interpreter in their current locations. Disable before moving them. Windows must allow this startup item. Sign-out ends the session, and sleep pauses monitoring.

The shortcut runs the equivalent of this foreground command. Use it on its own if you prefer manual startup.

~~~powershell
python scripts/response.py sync --watch --auto --notify high
~~~

Only one watcher can hold the queue lock. Avoid one-off syncs while it runs. They can import a new alert before automatic triage sees it. Use `list` to view the database without importing anything.

## Understand the heartbeat

| Status | Meaning | Next step |
|---|---|---|
| running | The manager log was readable at the last check | Check the time and refresh the HTML snapshot |
| retrying | Docker or the manager read failed | Check Docker Desktop and the lab containers |
| stale | No heartbeat for over 150 seconds | Check sleep, startup permissions and disk space, then run Enable if needed |
| stopped | The watcher exited cleanly | Run Enable to resume |

Run `python scripts/response.py status` for a current check. The HTML page is a snapshot. A successful manager read alone does not confirm agent connectivity. Verify agent health in Wazuh. Local health.json records the process ID, UTC timestamps, mode and consecutive read failures.

The watcher waits 30 seconds after a successful pass and 60 seconds after a failed read. It retries Docker reads without starting Docker itself. The last 5,000 lines of the current alerts file are scanned on each pass. Rotation, downtime and bursts can cause gaps. An unexpected process exit requires a restart or a new sign-in.

## Response policy

| Trigger | Automatic action |
|---|---|
| New eligible alert | Open one case per event ID and advance it to investigating |
| Rules 110101–110103 or 110107 | Attach endpoint review instructions |
| Rules 110104–110105 | Request actor and approval verification |
| Rule 110106 | Prioritize Defender remediation review |
| Rules 110108–110111 | Request destination and timing checks |
| Level 10–11 still investigating after 15 minutes | Record one escalation and request a Windows notification |
| Level 12–15 still investigating after 5 minutes | Record one escalation and request a Windows notification |

The automatic notification clock starts at automatic triage. An acknowledgement or previous escalation suppresses duplicate escalation. The [Case desk](Case-Management.md) measures first response from case opening. Escalation runs on the next watcher pass and leaves the case in investigation. Sign-in mode requests notifications for high and critical alerts only. Windows may suppress popups. No external messages are sent. Previously imported cases retain their existing state. No live files, accounts or firewall rules are changed.

## Verify the workflow

With the [network profile](Network-Monitoring.md) active, request the loopback lab dashboard and wait for a poll.

~~~powershell
curl.exe -sk -o NUL -w "%{http_code}" https://127.0.0.1:8443/
Start-Sleep -Seconds 40
python scripts/response.py list
~~~

Look for a new investigating case for rule 110108. Refresh the dashboard and expand it to see the Network instructions. This low-priority check should produce no high-priority popup. After matching its time and destination in Wazuh, replace 3 with the actual case number.

~~~powershell
python scripts/response.py update 3 closed --outcome expected --note "Matched the authorized loopback test."
~~~

For a complete simulated containment and recovery run, use the isolated drill.

~~~powershell
python scripts/response.py drill
~~~

A synthetic critical event triggers a temporary marker move, restore and content check. The exercise uses a disposable queue and cleans up its own temporary folder. It never takes a user-supplied file path.

## Stop or uninstall

~~~powershell
python scripts/response.py stop
pwsh -NoProfile -File scripts/Monitor.ps1 Disable
~~~

Stop ends the current watcher after the active pass. Disable also removes the matching sign-in shortcut. Both preserve case history. Keep the local evidence folder private.
