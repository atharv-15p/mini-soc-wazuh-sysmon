# Incident report · MiniSOC-Win · 28 December 2026

**Closed as authorized test activity.** Three custom alerts correspond to the three planned commands. The fourth command generated a built-in unusual-parent alert. No containment was warranted for these four processes. This review covers only the test window.

## Evidence timeline

Windows agent 001 reported Sysmon Event ID 1. Times below are process creation times in UTC from the Wazuh event data. The control time comes from the Windows event record. Manager and Windows timestamps differed slightly, so correlation used process GUIDs.

| UTC | Windows record | Command marker | Rule | Wazuh alert ID |
|---|---:|---|---:|---|
| 07:48:15.640 | 634 | MiniSOC-Shell | [110101](../assets/screenshots/110101.png) | 1798444094.831353 |
| 07:48:15.681 | 636 | MiniSOC-Script | [110102](../assets/screenshots/110102.png) | 1798444094.838142 |
| 07:48:16.015 | 638 | MiniSOC-Text | [110103](../assets/screenshots/110103.png) | 1798444095.845374 |
| 07:48:16.069 | 642 | MiniSOC-Control | 92052 | Outside custom export |

## Investigation

The test script started two command shells, one Windows PowerShell child and one literal text search from PowerShell 7. The arguments matched the planned echo, Write-Output and findstr operations. Review.ps1 found one custom rule match per positive process GUID in the manager export. The control GUID ending in d323-000000007000 appeared under built-in rule 92052 in the manager log and had no custom match.

The first run exposed a missed shell detection. Rule 92052 classified both cmd.exe processes as having an unusual parent. Adding that parent rule alongside 61603 let the custom rule match the intended marker while preserving 92052 for the control. This is a known benign trigger for this run. Future unusual-parent alerts still require review.

## Reproduction and limitations

Use [the setup guide](Setup.md) and [rule notes](Detections.md). The local correlation used sysmon-20261228-131815.csv and alerts-20261228-131837.jsonl. The numbered images are local views of real alert data. The marker filter limits visibility. This exercise verifies the collection and detection path and cannot establish that the rest of the endpoint was clean.

![Wazuh Discover showing all three alerts](../assets/screenshots/dashboard.png)
