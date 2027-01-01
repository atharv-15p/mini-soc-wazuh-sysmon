# Incident response and notifications

This guide describes manual triage. If [automatic monitoring](Continuous-Monitoring.md) is enabled, use its verification steps instead. Cases already in investigation can proceed directly to the next appropriate state.

The local queue turns each eligible Wazuh alert into one case. An analyst checks the evidence, records decisions and closes the case. No action changes firewall rules, disables accounts or isolates devices.

![Synthetic incident queue with an expanded investigation](../assets/screenshots/response-demo.png)

## Try it offline

Use Python 3.10 or newer from the repository root. No additional packages are required. Demo IDs below assume a fresh demo database.

~~~powershell
python scripts/response.py --demo sync
python scripts/response.py --demo list
Start-Process .\evidence\response-demo\index.html
~~~

Select a case to expand its history. Refresh the page after each change. The following tabletop exercise records simulated actions only.

~~~powershell
python scripts/response.py --demo update 3 investigating --note "Exercise. Review simulated Defender evidence."
python scripts/response.py --demo update 3 contained --note "Exercise. Assume isolation approved and completed."
python scripts/response.py --demo update 3 recovered --note "Exercise. Assume clean follow-up checks and restored access."
python scripts/response.py --demo update 3 closed --outcome confirmed --note "Exercise complete. Review response time."
~~~

## Follow live alerts

Use the [local stack](Setup.md) with Docker Desktop and the MiniSOC-Win agent. Start with a silent baseline so existing alerts do not trigger popups.

~~~powershell
python scripts/response.py sync
Start-Process .\evidence\response\index.html
python scripts/response.py sync --watch --notify high
~~~

Keep the terminal open. Ctrl+C stops polling. The watcher reads the last 5,000 lines of the current manager alert log 30 seconds after each successful pass. Rotation or bursts can leave gaps. Failed Docker reads retry after 60 seconds. Repeated event IDs do not create new cases or notifications. Separate alerts about the same activity still create separate cases.

Each batch triggers at most one Windows notification with a count and highest priority. Windows can suppress banners. The queue is the durable record. Changing the threshold does not replay old notifications. Omit `--notify` for silent operation.

| Wazuh level | Local priority | Starting point |
|---|---|---|
| 1–5 | low | Match against the test schedule |
| 6–9 | medium | Check whether the change was approved |
| 10–11 | high | Review privileged access promptly |
| 12–15 | critical | Review Defender evidence and remediation first |

Only rules 110101–110111 from [monitored endpoints](Endpoints.md) qualify. Built-in file integrity alerts and unrelated Wazuh rules stay in Wazuh. The priority reflects the rule level and does not establish compromise.

## Repeat the live check

Stop any other watcher first. With the [network profile](Network-Monitoring.md) active, sync once, then request the local lab dashboard. The certificate exception applies to this loopback test only.

~~~powershell
python scripts/response.py sync
curl.exe -sk -o NUL -w "%{http_code}" https://127.0.0.1:8443/
Start-Sleep -Seconds 10
python scripts/response.py sync --notify low
python scripts/response.py list
python scripts/response.py sync
~~~

During v1.5.0 validation, the dashboard returned HTTP 302. Rule 110108 opened one low-priority case, the Windows notification command succeeded and the next sync imported zero duplicates. The analyst recorded investigation and closed the case as expected activity. Popup visibility was not independently verified.

Use the actual case number from the list in place of 1. Check the event time and ID in Wazuh Discover before recording a conclusion.

~~~powershell
python scripts/response.py update 1 investigating --note "Checking rule 110108 against the dashboard request."
python scripts/response.py update 1 closed --outcome expected --note "Matched the authorized local test."
~~~

## Response playbooks

| Signal | Investigate | Respond and verify |
|---|---|---|
| Process and application markers, 110101–110103 and 110107 | Compare time, process parent and marker with the exercise | Close planned activity as expected. Document unintended matches as false positives and retest the rule with a control. |
| Account and administrator changes, 110104–110105 | Check the actor, affected account, group and change approval | Escalate unexplained changes to the system owner. Record approved remediation and verify membership after recovery. |
| Defender, 110106 | Check detection time, affected item and remediation history | Escalate unresolved findings. Record authorized containment, follow-up scan results and recovery approval. |
| Network signals, 110108–110111 | Compare the process, destination or sensor marker with the planned lab run | Confirm scope and timing. Investigate unexplained repeats before closing. A dashboard connection alone does not prove an attack. |

Start every case with `investigating`. Close directly when containment is unnecessary. If contained, record `recovered` before closure. Choose `expected`, `false-positive` or `confirmed` and give a short reason. Keep sensitive evidence in Wazuh. The [incident report](Incident-Report.md) shows how to document a finding.

## Local records

Live and demo data use separate folders under `evidence/`. Each contains a SQLite database and an HTML snapshot. Notes are plain text and may also appear in shell history. Use sanitized summaries. The timeline is a single-user record without tamper protection. Restrict folder access, retain only needed records and keep both folders out of releases.
