![Mini SOC with Wazuh and Sysmon by Atharv](media/banner.png)

# Mini SOC with Wazuh and Sysmon

[Watch the 42-second demo](media/demo.mp4) · [Download v1.1.0](https://github.com/atharv-15p/mini-soc-wazuh-sysmon/releases/tag/v1.1.0) · [Setup guide](SETUP.md) · [Incident report](Incident-Report.md)

A Windows endpoint sends Sysmon process creation events to a local Wazuh stack. This lab follows four harmless commands from the Windows event log to the dashboard and checks which ones trigger custom rules.

**Result** — Four Sysmon records, three matching custom alerts and zero custom alerts for the control. Each positive match was verified by process GUID.

## Architecture

![Windows Sysmon events reach the agent, Wazuh manager, indexer and dashboard](media/architecture.png)

The Windows agent enrolls over TCP 1515 and forwards events over TCP 1514. The manager evaluates the [custom rules](config/mini_soc.xml). Filebeat sends alerts to the indexer, and Discover queries them through the dashboard. All three published ports bind to localhost.

## Demo and screenshots

The dashboard and evidence viewer use the same navy and mint palette as the banner. [Enable the theme or restore the stock dashboard](SETUP.md#navy-and-mint-theme).

The [silent walkthrough](media/demo.mp4) uses captured evidence from one test run. At 0:14, see the three hits in Discover. At 0:21, follow a PowerShell process by GUID. At 0:28, see how the shell rule changed.

![Wazuh Discover showing three custom alerts for MiniSOC-Win](screenshots/dashboard.png)

<details>
<summary>Inspect the three matched alerts</summary>

![Shell alert 110101](screenshots/110101.png)
![PowerShell alert 110102](screenshots/110102.png)
![Findstr alert 110103](screenshots/110103.png)

</details>

## What changed after the first test

The first run caught PowerShell and Findstr but missed the marked command shell. Wazuh had classified both shell commands under built-in rule 92052 because of their parent process. Adding 92052 alongside 61603 as a parent for the custom shell rule fixed the missed match. The second shell command still triggered 92052, providing evidence that the control reached the manager.

## Detection results

See the [investigation steps and false-positive notes](Detections.md) for each rule.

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

## Author

**[Atharv](https://github.com/atharv-15p)** · Individual project

Project contributions include lab setup, detection testing and tuning, alert investigation, and documentation.
