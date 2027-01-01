# Detection and investigation guide

See [the enhanced monitoring guide](Endpoint-Monitoring.md#triage) for endpoint rules 110104–110107.

## MITRE ATT&CK context

See [detection engineering](Detection-Engineering.md) for the account mappings, the ten-minute sequence, live tuning results and the ATT&CK Navigator layer.

| Test | Technique context | Evidence and limit |
| --- | --- | --- |
| 110101 | [T1059.003 · Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | The event records a marked cmd.exe command. The control also uses cmd.exe. |
| 110102 | [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/) | The marked Write-Output invocation exercises command-line visibility. |
| 110103 | Unmapped | Findstr reads a supplied line. This test provides no evidence of file discovery or collection. |

These mappings identify the interpreters used in the exercise. A marker match alone cannot establish malicious intent or technique-wide detection coverage.

The rules use Wazuh rule 61603 for Sysmon process creation. The shell rule also accepts 92052 because Wazuh classified cmd.exe launched from this PowerShell host as having an unusual parent. The severity values are lab priorities. A command line records the requested action. It cannot prove what the program printed or whether it succeeded.

## 110101 · Command shell · Level 3

**Question** — Can the analyst distinguish a marked echo from other command shell activity?

Look for cmd.exe followed by an echo of MiniSOC-Shell. Check that the parent is the PowerShell session running Test-Events.ps1 and that the process GUID matches the local record. Compare the control, which uses the same executable and a different marker.

**False positives** — Build scripts and tutorials can print the same string. The control can still generate built-in alert 92052. Keep that detection enabled. Check the script path and run window before closing. This lab rule can replace a higher severity built-in alert for matched commands. Keep it confined to the lab.

## 110102 · PowerShell · Level 5

**Question** — Does telemetry retain the child shell's inline command?

The test launches powershell.exe with no profile and a Write-Output command containing MiniSOC-Script. Inspect the full command for additional statements. Compare the child image, parent image and timestamp with the local log. A matching string in a longer command warrants separate review.

**False positives** — Automated tests can replay this example. Limit any suppression to a verified test account and scheduled window. Avoid suppressing every PowerShell event from the same parent.

## 110103 · Literal search · Level 4

**Question** — Can the analyst identify a search utility launched by the test script?

Check findstr.exe, its /L argument and MiniSOC-Text. The script supplies one line on standard input. Event 1 does not capture that input. Check for extra file paths in the command line and review the script before concluding what was searched.

**False positives** — Diagnostic scripts may search logs for the same token. If those are frequent, constrain the rule to the exact argument sequence and check the executable location. A renamed utility may escape this test.

## Control and tuning

The control runs cmd.exe /d /c echo MiniSOC-Control. Require a local Event 1 and zero custom alerts for its GUID. A missing event is inconclusive. For stronger proof, replay the control in the manager rule tester. Recheck all three positives after every rule change. The Sysmon filter excludes most unmarked processes, so this exercise cannot measure coverage or false-positive rates for a production network.
