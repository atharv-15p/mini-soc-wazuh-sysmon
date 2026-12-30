# Enhanced endpoint monitoring

## What reaches the local Wazuh manager

| Source | Selected data | Where to check |
| --- | --- | --- |
| Security | Failed logon 4625, account creation/deletion 4720/4726, local group changes 4732/4733 and lockout 4740 | Discover, filtered by event ID |
| Application | Critical and error events plus provider MiniSOC warning 913 | Rule 110107 for the validation warning |
| Defender Operational | Detection 1116, action 1117, failed action 1118 and real-time protection disabled 5001 | Rule 110106 and native Defender rules |
| Sysmon | Event 1 for marked commands and wscript, cscript, mshta or regsvr32. Event 11 for file creation in the watch folder | Sysmon Operational log and matching alerts |
| File integrity | Real-time metadata and hashes in C:\ProgramData\MiniSOC\Watch. Scheduled reconciliation every 12 hours. No file content diffs | File Integrity Monitoring |
| Syscollector | Hardware, OS, installed packages and Windows updates on startup and every 12 hours | Agent inventory |

Only events that trigger alert rules appear in the alert index. A missing alert does not establish that a channel is broken. Windows audit policy and Defender availability affect event generation. No audit or antivirus settings are changed.

## Live verification

The lab agent connected and subscribed to all four event channels. Two test runs each produced an indexed Application warning (110107) and three file integrity alerts for the test file (554 added, 550 modified, 553 deleted). Sysmon event 11 was verified locally. The original process test produced 110101–110103 once each, and the control had no custom match.

Inventory populated the OS, hardware, installed software and Windows update indexes. The released profile explicitly disables user, group, service, browser extension, port, network and process inventory. Current index counts for those categories were zero after the final synchronization.

Rules 110104–110106 have offline pattern coverage only. The test did not create accounts, grant privileges or generate a real antivirus detection.

## Deploy

For the current release use the [network monitoring upgrade guide](Network-Monitoring.md). The instructions below describe the older marker-only baseline. Use `-From 1.2` with the current upgrade and restore scripts for that baseline.

For a fresh installation follow [Setup](Setup.md). For an existing v1.2 lab use PowerShell 7 from the repository root. Keep the original deployment directory, including its private .lab and evidence folders. If your checkout is separate, copy only the updated config/mini_soc.xml to the original deployment's config folder and run its existing Lab.ps1 Rules command there. Avoid launching a duplicate Docker stack.

1. Run `.\tests\Validate.ps1`, then `.\scripts\Lab.ps1 Rules` in the deployment folder. Wait for the manager to restart.
2. Confirm the installed Sysmon policy is still the original [marker profile](../config/legacy/sysmon.xml). The upgrade replaces it. Do not use on a managed machine or if either policy was customized.
3. Run `.\scripts\Upgrade-Endpoint.ps1 -From 1.2` in administrator PowerShell 7 from the new checkout. The script checks the original agent XML, stores a backup beside ossec.conf, applies [the new Sysmon filter](../config/sysmon.xml) and restarts the agent. No reinstall or new enrollment is needed.
4. Confirm MiniSOC-Win is Active. Check the local agent log for channel errors and completion of the first file scan. Allow time for inventory synchronization.

## Validate without changing accounts

Run `.\scripts\Test-Enhanced.ps1` as administrator after the first file scan. This registers a MiniSOC Application source if needed, writes a labeled warning, creates and edits a uniquely named text file and removes that file. It checks Application 913 and Sysmon 11 locally. It does not create users, change privileges or introduce malware.

In Discover use `agent.name:"MiniSOC-Win" AND rule.id:110107` for the warning. Search the file name separately under File Integrity Monitoring and confirm added, modified and deleted events. Check inventory separately. Run the [original tests](Setup.md#verify-evidence) to verify marker alerts. The Evidence command exports only 110101–110103 to avoid including unrelated endpoint activity.

## Triage

| Rule | Investigate | Possible benign explanation |
| --- | --- | --- |
| 110104 | Compare the creator, new account and creation time with approved work | Onboarding |
| 110105 | Match group SID S-1-5-32-544 and verify the member was authorized | Approved support access |
| 110106 | Review Defender severity, file and action outcome. Check later events before closing | Defender false positive or previously contained item |
| 110107 | Match the provider, warning ID and test window | Intentional validation |

Filter the new custom alerts with `rule.groups:mini_endpoint`. These rules extend built-in parents. Offline pattern checks cannot prove every Windows event will follow the expected parent chain.

## Restore v1.2

Run `.\scripts\Upgrade-Endpoint.ps1 -From 1.2 -Restore` as administrator from this checkout. It restores the original agent backup and bundled v1.2 Sysmon policy. If reverting the manager too, restore the prior release's config/mini_soc.xml and run Lab.ps1 Rules in the original deployment directory. Existing logs, inventory history, the test event source and the watch directory remain on disk.
