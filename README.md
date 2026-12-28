# Mini SOC with Wazuh and Sysmon

A Windows endpoint sends Sysmon process creation events to a local Wazuh stack. This lab follows four harmless commands from the Windows event log to the dashboard and checks which ones trigger custom rules.

**Result** — Four Sysmon records, three matching custom alerts and zero custom alerts for the control. Each positive match was verified by process GUID.

[Setup and architecture](SETUP.md) · [Detection notes](Detections.md) · [Incident report](Incident-Report.md) · [Custom rules](config/mini_soc.xml)

![Wazuh Discover showing three custom alerts for MiniSOC-Win](screenshots/dashboard.png)

## What changed after the first test

The first run caught PowerShell and Findstr but missed the marked command shell. Wazuh had classified both shell commands under built-in rule 92052 because of their parent process. Adding 92052 alongside 61603 as a parent for the custom shell rule fixed the missed match. The second shell command still triggered 92052, providing evidence that the control reached the manager.

## Detection results

| Process | Test marker | Expected custom rule | Observed |
| --- | --- | --- | --- |
| cmd.exe | MiniSOC-Shell | 110101 | [One alert](screenshots/110101.png) |
| powershell.exe | MiniSOC-Script | 110102 | [One alert](screenshots/110102.png) |
| findstr.exe | MiniSOC-Text | 110103 | [One alert](screenshots/110103.png) |
| cmd.exe | MiniSOC-Control | None | Built-in 92052 only |

The dashboard screenshot comes from Wazuh Discover. The three detail images come from the local evidence viewer, which joins manager alerts to Windows events. The dashboard uses local time and the investigation timeline uses UTC.

## Reproduce the test

Start with the [Windows setup guide](SETUP.md) for Wazuh 4.14.5, Docker Desktop, PowerShell 7 and Sysmon. To inspect the command patterns without installing the monitoring services, run this in PowerShell 7 from the repository root.

```powershell
.\Check-Rules.ps1
```

After enrollment, run `.\Test-Events.ps1` in administrator PowerShell 7. Wait for ingestion, then run the following from the project directory.

```powershell
.\Lab.ps1 Evidence
.\Review.ps1
```

In Discover, select `wazuh-alerts-*`, set the time range to the test window and search for `rule.groups: mini_soc`. For the control, clear the group filter and check the process GUID separately.

## Scope and privacy

The Sysmon filter deliberately selects marked commands. These results demonstrate event collection, rule tuning and investigation in a controlled lab. They cannot establish general attack coverage. Keep the default Docker credentials confined to an isolated local lab and review the [data handling notes](SECURITY.md) before sharing evidence.
