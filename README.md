![Mini SOC with Wazuh and Sysmon by Atharv](assets/images/banner.png)

# Mini SOC with Wazuh and Sysmon

[![Lab checks](https://github.com/atharv-15p/mini-soc-wazuh-sysmon/actions/workflows/validate.yml/badge.svg)](https://github.com/atharv-15p/mini-soc-wazuh-sysmon/actions/workflows/validate.yml)
[![Release](https://img.shields.io/github/v/release/atharv-15p/mini-soc-wazuh-sysmon?color=60ebcd)](https://github.com/atharv-15p/mini-soc-wazuh-sysmon/releases/latest)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14.5-173852)
![PowerShell](https://img.shields.io/badge/PowerShell-7-173852)
[![License](https://img.shields.io/badge/License-MIT-60ebcd)](LICENSE)

[Watch the process demo](assets/demo/demo.mp4) · [Latest release](https://github.com/atharv-15p/mini-soc-wazuh-sysmon/releases/latest) · [Setup guide](docs/Setup.md) · [Incident report](docs/Incident-Report.md)

## Enterprise SOC Command Center · v3.0.0

Start a shift with the active queue, first-response deadlines, endpoint connectivity, Wazuh findings and the latest local benchmark. Select a day to investigate case activity or download a one-page summary for a handoff.

[Command center guide](docs/Command-Center.md) · [Sample executive briefing](assets/demo/briefing-sample.pdf) · [Dashboard sign-in](docs/Access.md)

![Command center with synthetic workload, activity and coverage](assets/screenshots/command-center.png)

## Security compliance and configuration management

Open **Compliance** to compare Windows benchmark results, review Wazuh guidance and export selected checks. The optional assessment profile preserves a backup and leaves remediation decisions to the analyst. [Enable assessments and interpret drift](docs/Compliance.md).

![Compliance dashboard with two fictional training assessments](assets/screenshots/compliance.png)

## Vulnerability management and security posture assessment

Open **Posture** to review Wazuh-reported CVEs, compare package inventory coverage across endpoints and document remediation decisions. [Read the workflow and coverage limits](docs/Posture.md).

![Posture dashboard with three fictional training records](assets/screenshots/posture.png)

## Advanced case management and analyst collaboration

Open **Case desk** to find unassigned incidents, check response deadlines and review analyst workloads. Claim a case, leave a handoff comment and request a second review. [Explore the workflow and response targets](docs/Case-Management.md).

![Case desk showing three synthetic cases and analyst workloads](assets/screenshots/case-desk.png)

## Role-based access control and user management

Open the private dashboard launcher to create the first administrator. Select your account name to manage users, review activity or change your password. [Compare roles and set up access](docs/Access.md).

![Account page with three synthetic dashboard users](assets/screenshots/accounts.png)

## Multi-endpoint monitoring and management

Open **Endpoints** to check Wazuh connections, find devices with urgent cases and assign local groups and importance labels. Select a device to review its history. [See the fleet guide](docs/Endpoints.md) for setup, scope and verification.

![Synthetic endpoint inventory with three example agents](assets/screenshots/endpoints.png)

## Machine learning–based anomaly detection

Open **Anomalies** to compare current activity with the previous 30 days of local cases. Inspect the largest differences, check whether enough history is available or [run an isolated synthetic exercise](docs/Anomaly-Detection.md#try-it-immediately).

![Local anomaly model with synthetic examples](assets/screenshots/anomaly.png)

## Security orchestration and automated playbooks

Six local playbooks prepare evidence and guide review for incoming cases. Inspect the execution history, approve an isolated recovery exercise and export a run as JSON. [Explore SOAR and its safety limits](docs/SOAR.md).

![SOAR workspace showing a synthetic Defender exercise](assets/screenshots/soar.png)

## Advanced log search and threat hunting

Search retained events by UTC date, rule, priority, ATT&CK technique or indicator. Load recent Wazuh fields on demand, save private searches and export filtered case summaries. [Try three example hunts](docs/Threat-Hunting.md#three-starting-hunts).

![Threat hunting with synthetic cases and an interactive timeline](assets/screenshots/hunt.png)

## Intelligent alert correlation and risk scoring

Review active investigations in score order. Expand repeated low-risk dashboard connections into a timeline, inspect the points behind each score and track false positives by rule. [Read the scoring model and upgrade guide](docs/Risk-Scoring.md).

![Risk queue showing synthetic incidents and grouped alerts](assets/screenshots/risk-queue.png)

## Unified SOC management dashboard

Investigate a Wazuh alert, review related indicators, update the case and download an operations report from one local web app. The dashboard runs inside the existing watcher. [Open the dashboard guide](docs/Dashboard.md) or [try the offline demo](docs/Dashboard.md#try-it-without-docker).

[See the original dashboard layout](assets/screenshots/unified.png).

<details>
<summary>Monitoring capabilities and earlier releases</summary>

The Windows agent forwards selected Security, Application, Sysmon and Microsoft Defender events to a local Wazuh stack. It also monitors a dedicated folder for changes and inventories hardware, Windows updates and installed software.

**[Advanced SOC analytics and reporting · v1.9.0](docs/Analytics.md)** compares daily and weekly volumes, priorities, closure outcomes and response times. The watcher saves a local PDF each UTC day. [View a synthetic report](assets/demo/analytics-sample.pdf).

**[MITRE ATT&CK mapping and detection engineering · v1.8.0](docs/Detection-Engineering.md)** maps four Wazuh rules and flags new accounts added to Administrators within ten minutes. Explore the [Navigator layer](config/attack-layer.json) and review the false-positive tuning exercise.

**[Threat intelligence integration · v1.7.0](docs/Threat-Intelligence.md)** compares Wazuh alerts against local indicators. Optionally check established TCP peers against a downloaded IPsum feed. Matches appear in the incident queue with their source and priority.

**[Automated incident response and continuous monitoring · v1.6.0](docs/Continuous-Monitoring.md)** starts a watcher at Windows sign-in when enabled. It assigns a playbook, flags overdue investigations and retries failed Docker reads. Try the isolated containment and recovery exercise with `python scripts/response.py drill`.

**[Incident response and notifications · v1.5.0](docs/Incident-Response.md)** adds a local incident queue, Windows notifications and response playbooks. Follow a case from its Wazuh event ID through investigation and closure, or practice offline with synthetic cases.

**[Network monitoring · v1.4.0](docs/Network-Monitoring.md)** adds two scoped Sysmon filters, an isolated Suricata exercise and a local alert chart. The Windows profile watches connections to the lab dashboard and test DNS names. Suricata runs on demand inside its own Docker network namespace.

**[Enhanced endpoint monitoring · v1.3.0](docs/Endpoint-Monitoring.md)** documents the existing event channels, inventory, file monitoring and prior live validation.

**Original process test** — Four Sysmon records, three matching custom alerts and zero custom alerts for the control. Each positive match was verified by process GUID. The screenshots, diagram and demo document this original exercise.

</details>

**Contents** · [Architecture](#architecture) · [Demo](#demo-and-screenshots) · [Results](#detection-results) · [Run the lab](#reproduce-the-test) · [Roadmap](#roadmap)

## Architecture

![Windows Sysmon events reach the agent, Wazuh manager, indexer and dashboard](assets/images/architecture.png)

The Windows agent enrolls over TCP 1515 and forwards events over TCP 1514. The manager evaluates the [custom rules](config/mini_soc.xml). Filebeat sends alerts to the indexer, and Discover queries them through the dashboard. All three published ports bind to localhost.

## Demo and screenshots

![Synthetic operations dashboard with daily volumes and response metrics](assets/screenshots/analytics.png)

![Synthetic ATT&CK overview and linked account cases](assets/screenshots/attack-demo.png)

![Threat intelligence dashboard with synthetic indicators](assets/screenshots/intelligence-demo.png)

[Open the response guide](docs/Incident-Response.md) to try this synthetic queue. The live check produced one dashboard connection case and zero duplicates on replay.

![Incident queue with simulated cases](assets/screenshots/response-demo.png)

The dashboard and evidence viewer use the same navy and mint palette as the banner. [Enable the theme or restore the stock dashboard](docs/Setup.md#navy-and-mint-theme).

The [silent walkthrough](assets/demo/demo.mp4) uses captured evidence from one test run. At 0:14, see the three hits in Discover. At 0:21, follow a PowerShell process by GUID. At 0:28, see how the shell rule changed.

![Wazuh Discover showing three custom alerts for MiniSOC-Win](assets/screenshots/dashboard.png)

<details>
<summary>Inspect the three matched alerts</summary>

![Shell alert 110101](assets/screenshots/110101.png)
![PowerShell alert 110102](assets/screenshots/110102.png)
![Findstr alert 110103](assets/screenshots/110103.png)

</details>

## What changed after the first test

The first run caught PowerShell and Findstr but missed the marked command shell. Wazuh had classified both shell commands under built-in rule 92052 because of their parent process. Adding 92052 alongside 61603 as a parent for the custom shell rule fixed the missed match. The second shell command still triggered 92052, providing evidence that the control reached the manager.

## Detection results

See the [investigation steps and false-positive notes](docs/Detections.md) and [MITRE ATT&CK context](docs/Detections.md#mitre-attck-context).

| Process | Test marker | Expected custom rule | Observed |
| --- | --- | --- | --- |
| cmd.exe | MiniSOC-Shell | 110101 | [One alert](assets/screenshots/110101.png) |
| powershell.exe | MiniSOC-Script | 110102 | [One alert](assets/screenshots/110102.png) |
| findstr.exe | MiniSOC-Text | 110103 | [One alert](assets/screenshots/110103.png) |
| cmd.exe | MiniSOC-Control | None | Built-in 92052 only |

The dashboard screenshot comes from Wazuh Discover. The three detail images come from the local evidence viewer, which joins manager alerts to Windows events. The dashboard uses local time and the investigation timeline uses UTC.

## Reproduce the test

Start with the [Windows setup guide](docs/Setup.md) for Wazuh 4.14.5, Docker Desktop, PowerShell 7 and Sysmon. To inspect the command patterns without installing the monitoring services, run this in PowerShell 7 from the repository root.

```powershell
.\tests\Validate.ps1
```

After enrollment, run `.\scripts\Test-Events.ps1` in administrator PowerShell 7. Wait for ingestion, then run the following from the project directory.

```powershell
.\scripts\Lab.ps1 Evidence
.\scripts\Review.ps1
```

In Discover, select `wazuh-alerts-*`, set the time range to the test window and search for `rule.groups: mini_soc`. For the control, clear the group filter and check the process GUID separately.

## Repository guide

| Folder | What to look for |
| --- | --- |
| [config](config/mini_soc.xml) | Wazuh rules, Sysmon filters, event channel and dashboard CSS |
| [docs](docs/Setup.md) | Deployment, [troubleshooting](docs/Setup.md#troubleshooting), detection notes and incident timeline |
| [scripts](scripts/Lab.ps1) | Manage the stack, enroll the agent and review evidence |
| [tests](tests/Validate.ps1) | Offline validation and a separate administrator diagnostic |
| [assets](assets/images/architecture.png) | Diagram, banner, screenshots and video |

The [CI workflow](.github/workflows/validate.yml) runs Windows configuration checks and a separate Linux Suricata exercise. Full validation requires a Windows endpoint connected to the manager.

## Roadmap

- Test the rules against sanitized events in a disposable Wazuh manager.
- Measure event-to-alert latency across repeated runs.

## Scope and privacy

Sysmon collects marked commands and selected Windows utilities. The filters leave gaps in visibility. Keep default credentials confined to an isolated local lab and review the [data handling notes](SECURITY.md) before enabling expanded collection.

## Author

**[Atharv Padile](https://github.com/atharv-15p)**

Project contributions include lab setup, detection testing and tuning, alert investigation, and documentation.

Original code and documentation are available under the [MIT license](LICENSE). Third-party tools retain their own licenses.
