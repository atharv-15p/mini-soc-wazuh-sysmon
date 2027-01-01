# MITRE ATT&CK mapping and detection engineering

The [Wazuh rules](../config/mini_soc.xml) supply technique IDs to new manager alerts. The incident queue reads the current rule mappings locally, so historical cases also display today's labels. Counts include closed and synthetic cases in the selected queue. A label describes the observed behavior. It cannot establish intent or measure overall detection coverage.

![Synthetic ATT&CK overview and DE-01 investigation](../assets/screenshots/attack-demo.png)

## Mapping decisions

| Rule | ATT&CK technique | Tactic | Evidence boundary |
|---|---|---|---|
| 110101 | [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | Execution | A marked cmd.exe exercise only |
| 110102 | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Execution | A marked PowerShell exercise only |
| 110104 | [T1136 Create Account](https://attack.mitre.org/techniques/T1136/) | Persistence | Windows 4720. The rule does not distinguish a domain account from a local one |
| 110105 | [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | Persistence and Privilege Escalation | Windows 4732 targeting the built-in Administrators group |

Seven rules remain unmapped. Findstr reading a supplied line does not demonstrate file discovery. Generic Defender alerts, application tests, loopback connections, DNS and Suricata markers lack sufficient context to infer a specific adversary technique. An IP reputation hit alone also has no technique assignment.

## DE-01 · New account added to Administrators

**Hypothesis.** A newly created account receiving administrator privileges soon afterwards warrants prompt review. Approved provisioning is a common benign explanation.

1. Select rule 110104 and event 4720. Read the new account's target SID.
2. Select rule 110105 and event 4732 for group SID S-1-5-32-544. Read the added member's SID.
3. Require the same agent ID and account SID. Sort by Wazuh alert time and pair with the latest creation 0–600 seconds earlier, inclusive.
4. Raise the open or investigating membership case to critical once. Record the creation case number and time difference. Keep the original Wazuh level intact. Automatic monitoring uses the critical notification and escalation policy.

Both alerts must exist in the same input batch. The watcher rereads up to 5,000 current log lines. Rotation, high volume, missing audit events and cross-host changes can break the match. The comparison uses Wazuh timestamps, which can be affected by ingestion delays. Account SIDs stay in memory during the join. The case database stores the case link.

**Investigate.** Open the two cases and locate both event IDs in Wazuh. Verify the actor, target, group, originating host and approval record. Check subsequent sign-ins and privilege changes. Escalate unexplained activity to the system owner. Record approved remediation and verify membership before closure. The watcher makes no account changes.

## Deploy and verify

From the repository root with the [lab installed](Setup.md), back up any customized manager rules. Run the offline tests before applying the rules. The Rules action replaces the lab rule file and briefly interrupts manager and dashboard access.

~~~powershell
pwsh -NoProfile -File tests/Validate.ps1
python -m unittest discover -s tests -p test_response.py
pwsh -NoProfile -File scripts/Lab.ps1 Rules
~~~

For an existing watcher, run `python scripts/response.py stop`, wait for stopped status and run `pwsh -NoProfile -File scripts/Monitor.ps1 Enable`. Check `python scripts/response.py status` and open `evidence/response/index.html`. See [continuous monitoring](Continuous-Monitoring.md) for startup options.

Use the [process exercise](Detections.md) and inspect the new manager alerts in Discover. Filter on `rule.groups:mini_soc` and expand `rule.mitre.id`. During v1.8 validation the first pass produced an extra 110102 alert because the launcher also contained the marker. The tuned expression requires the marker at the end of the command with optional closing quotes and whitespace. This deliberately excludes additional trailing statements. A wrapper ending in the same marker can still match.

The repeat run produced one each of 110101, 110102 and 110103. Only the first two carried technique IDs. No extra wrapper alert appeared. The identity sequence was validated with synthetic data only. Tests include the 600-second boundary, late delivery, alternate SIDs, wrong group, wrong agent, reversed timing, replay and closed cases.

## ATT&CK Navigator

Download the [Enterprise layer](../config/attack-layer.json) and open it as a local layer in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Blue marks exercises and mint marks account changes. The two uncolored parent entries expand their sub-techniques. The layer contains no case data.

When changing mappings, update the XML, [technique catalog](../scripts/techniques.py) and expected mapping test together. Regenerate the layer in PowerShell 7 and rerun the tests.

~~~powershell
python scripts/techniques.py | Set-Content -Encoding utf8NoBOM config/attack-layer.json
~~~

To roll back, restore the prior rule file and run the Rules action again. Stop the watcher before reverting its code. Preserve the local evidence folder. Existing case history remains on disk.
