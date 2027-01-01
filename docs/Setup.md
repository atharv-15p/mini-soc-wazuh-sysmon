# Setup and validation

For v2.4 see the [anomaly detector upgrade and privacy guide](Anomaly-Detection.md#upgrade-and-privacy).

For v2.3, see the [SOAR upgrade and verification guide](SOAR.md#upgrade-and-verify).

For v2.2, see [upgrading and verifying Threat hunting](Threat-Hunting.md#upgrade-and-verify).

For v2.1, see the [risk queue upgrade and validation steps](Risk-Scoring.md#upgrade-and-validate).

For the [unified SOC dashboard](Dashboard.md), use the offline demo or enable the local server after setting up the watcher.

For v1.9 reporting, [install the PDF dependency and configure analytics](Analytics.md#setup) before starting the watcher.

For existing deployments, follow the [v1.8 rule deployment and verification steps](Detection-Engineering.md#deploy-and-verify).

After configuring the watcher, see [threat intelligence integration](Threat-Intelligence.md) for the optional public feed, private indicators and TCP coverage.

For optional sign-in startup, automatic triage and escalation, see [continuous monitoring](Continuous-Monitoring.md). Choose one watcher mode per queue.

After enrollment, follow the [incident response guide](Incident-Response.md) to enable local Windows notifications. Its offline exercise requires only Python 3.10 or newer.

This single-PC exercise follows three harmless Windows processes from creation through alert review. A fourth process checks that the rules exclude unrelated commands. The marker strings make the experiment repeatable. These rules do not detect arbitrary attacks.

For existing installations, read the [network upgrade and rollback instructions](Network-Monitoring.md) before continuing.

## Architecture

```mermaid
flowchart LR
  subgraph Windows
    P[Four test processes] --> S[Sysmon process filter]
    S -->|Events 1, 3, 11, 22| E[Operational log]
    W[Security, Application, Defender] --> A
    F[File integrity and inventory] --> A
    J[Private EVE file] --> A
    E --> A[Wazuh agent]
  end
  subgraph Docker Desktop
    T[Isolated HTTP and DNS exercise] --> U[Suricata]
    U -->|Optional local alert export| J
    M[Wazuh manager] -->|Filebeat| I[Indexer]
    I --> D[Dashboard]
    M -->|Agent status| D
  end
  A -->|1515 enrollment and 1514 events| M
  D -->|HTTPS 8443| B[Local browser]
```

## Run on Windows x64

Use PowerShell 7 (pwsh) in the repository root, Git and Docker Desktop with Linux containers. Allow several GB for images and extra space for logs. Keep Docker running while testing. This lab uses the official [single-node stack pinned to 4.14.5](https://github.com/wazuh/wazuh-docker/tree/v4.14.5/single-node) and matching agent. Keep the default lab credentials private and the ports on loopback. Use a trusted, single-user PC.

1. Run the following once for initial deployment. Check validates the generated Compose file. Start generates certificates on first use, launches the stack, validates the manager rules and restarts the manager.

```powershell
.\scripts\Lab.ps1 Check
.\scripts\Lab.ps1 Start
```

2. On a clean endpoint only, review [Microsoft's terms](https://learn.microsoft.com/sysinternals/license-terms). If accepted, run the following once in an administrator PowerShell 7 session. This installs two persistent services, backs up the new agent configuration and enables [enhanced endpoint monitoring](Endpoint-Monitoring.md). It stops if it finds an existing installation. For an already managed PC, use a separate clean lab instead of replacing its policy.

```powershell
.\scripts\Endpoint.ps1 -AcceptSysmonLicense
```

3. Run `.\scripts\Lab.ps1 Status` until MiniSOC-Win is Active. Visit [the local dashboard](https://127.0.0.1:8443). Expect a lab certificate warning on this address. The username is **admin**. Read INDEXER_PASSWORD from the manager section of `.lab/wazuh-docker/single-node/lab.yml` privately.
4. Run `.\scripts\Test-Events.ps1` in administrator PowerShell 7 and check for four records. After ingestion run `.\scripts\Lab.ps1 Evidence`. This saves custom alerts from the last 5,000 current manager log entries. Use the event time and process GUID to distinguish runs.
5. In Discover, choose `wazuh-alerts-*`, select the last 15 minutes and search `agent.name:"MiniSOC-Win" AND (rule.id:110101 OR rule.id:110102 OR rule.id:110103)`. Expand each result and compare its data.win.eventdata fields with the CSV. Review [the use cases](Detections.md).
6. After editing config/mini_soc.xml run `.\scripts\Lab.ps1 Rules` and repeat the tests. Stop containers with `.\scripts\Lab.ps1 Stop`. Start resumes with the same volumes. Windows services stay installed. To retire the lab, uninstall Wazuh Agent from Installed Apps and run `& .\.lab\Sysmon\Sysmon64.exe -u` as administrator if installed by this lab.

## Troubleshooting

- If the dashboard is starting, wait a few minutes. Inspect logs from .lab/wazuh-docker/single-node with `docker compose -p minisoc -f lab.yml logs --tail 60`. For an indexer memory map error, check Docker's Linux vm.max_map_count against the minimum in that error.
- For a missing agent, check ports 1514 and 1515 with Test-NetConnection against 127.0.0.1 and inspect the agent's ossec.log under Program Files (x86)\ossec-agent.
- For missing local records, check Event Viewer under Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. For missing manager alerts, check the agent channel, rule validation and agent connection. For indexed results missing only in the browser, check the time filter and Filebeat logs.
- Keep .lab and evidence private. They can include keys, account names and command lines. Share reviewed, redacted evidence only.

[Sysmon event reference](https://learn.microsoft.com/sysinternals/downloads/sysmon) · [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)

## Verify evidence

Run `.\tests\Check-Rules.ps1` for fast pattern tests. For live confirmation run `.\scripts\Review.ps1` after Evidence. It reads the newest CSV and JSONL, requires one matching alert for each positive GUID, checks the control and writes local HTML views. If it fails, check the first failing rule and compare the same run's GUIDs before retrying. The JSONL can contain earlier runs.

To regenerate images on a Windows PC with Python and Edge, run `python -m pip install --target .lab/browser playwright` once, then `python scripts/Screenshots.py`. The numbered images show the local evidence viewer. The dashboard image uses Wazuh Discover. Check its time filter and results before sharing. tests/Verify-Endpoint.ps1 is an optional administrator diagnostic that can restart the lab agent, log its status privately and run the tests.

## Navy and mint theme

In PowerShell 7, open the original deployment folder after starting the stack. Run `.\scripts\Lab.ps1 Theme` to enable the palette. Wait for the dashboard to restart and press Ctrl+Shift+R at [local Wazuh](https://127.0.0.1:8443). Run `.\scripts\Lab.ps1 StockTheme` to restore the default dashboard. Both actions recreate only the dashboard container. The local reports generated by Review.ps1 always use the navy palette.

The theme enables Wazuh dark mode and adds config/dashboard.css to a local copy of the 4.14.5 rendering template. The lab mounts that copy read-only and remembers the selection under .lab. After changing the CSS, run Theme again. Test compatibility before changing image versions. GitHub controls its own page background.

| Element | Color |
| --- | --- |
| Background | `#081728` |
| Panels | `#10273E` |
| Primary text | `#F1F6FF` |
| Actions and highlights | `#60EBCD` |
