# Security orchestration and automated playbooks

Open **SOAR** in the [local dashboard](Dashboard.md). Each automatic import prepares a case evidence snapshot, applies a rule-based playbook and records the steps. A high or critical case waits for an analyst decision about an isolated exercise. The original case remains under analyst control.

![Synthetic playbook approvals and captured evidence](../assets/screenshots/soar.png)

## How a run works

~~~mermaid
flowchart LR
    A[New automatic case] --> B[Select playbook]
    B --> C[Snapshot metadata and count related cases]
    C --> D{High or critical priority?}
    D -->|No| E[Evidence prepared]
    D -->|Yes| F[Await decision]
    F -->|Decline| G[Declined]
    F -->|Approve| H[Move and restore an inert marker]
    H --> I{Contents verified?}
    I -->|Yes| J[Simulation complete]
    I -->|No| K[Failed]
    K -->|Analyst retries| F
~~~

The first matching row wins. The decision uses stored case priority. A higher score in the [risk queue](Risk-Scoring.md) alone does not trigger an exercise.

| Playbook | Trigger | Analyst review |
|---|---|---|
| PB-06 · Privilege correlation | DE-01 linked account and group change | Compare both case references and verify the grant |
| PB-04 · Defender | Rule 110106 | Check detection and remediation in Windows Security |
| PB-05 · Indicator | Local TCP match or non-exercise indicator hit | Check reputation age and independent evidence |
| PB-03 · Identity | Rule 110104 or 110105 | Verify the actor and provisioning approval |
| PB-02 · Network | Rules 110108–110111 | Compare timing and destination with lab activity |
| PB-01 · Endpoint | Remaining process or application rules | Confirm the marker or provider against the test |

The watcher prepares one run per case and playbook. Replayed alert IDs do not retrigger the same run. A later DE-01 correlation can start PB-06 and cancel the earlier outstanding request. Moving the case beyond investigation cancels pending or failed requests. Previously imported cases have no automatic backfill. Select an eligible open or investigating case and choose **Prepare evidence** to run it manually.

## Decisions and evidence

1. Filter **Execution history** by **Needs review**. Expand a run and inspect its snapshot, trigger, timestamps and recommendation.
2. Choose **Open case** to verify underlying records. The related case count covers cases with the same rule observed during the preceding hour and already present at capture. It excludes the current case. For TCP observations, all local TCP matches share the same source category.
3. Choose **Approve simulation** to run the [isolated exercise](Continuous-Monitoring.md) or **Decline** to end the request. Approval creates an inert temporary file, moves it, restores it, checks its contents and cleans up. A failed exercise requires another explicit decision. No live account, process, firewall rule or incident state is modified by this exercise.
4. Use **Evidence JSON** to download the snapshot and run history. The file includes case references, Wazuh alert ID when available, priority, rule, technique, timestamps and indicator source names. It omits addresses, raw indicator values, command lines and analyst notes. Protect downloaded files even when sharing a demo.

A completed run means the evidence workflow or approved simulation finished. It does not mean the underlying incident was resolved. Use the normal case workflow to record actual response actions and closure.

## Metrics and limits

Counts cover all runs in the current database. Completed includes low and medium evidence-only runs. Failed shows outstanding failures. Retried runs retain the earlier failure in their timeline. Mean preparation time measures local metadata collection and preparation in milliseconds, excluding analyst wait, exercise execution and final database commit.

The single-user dashboard does not authenticate an independent second approver. Anyone with a valid private launcher can submit a decision. Keep the evidence directory private. This history is a local operational record without tamper protection.

## Upgrade and verify

Keep the existing repository and evidence folder. Stop the old watcher, wait for stopped status and restart it with Windows sign-in enabled.

~~~powershell
python scripts/response.py stop
python scripts/response.py status
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py dashboard open
~~~

For a fresh installation, follow the [dashboard guide](Dashboard.md). The watcher must have automatic triage enabled for new case triggers. A manual sync without the automatic option leaves new cases available for **Prepare evidence**.

For offline practice, start the [demo watcher](Dashboard.md#try-it-without-docker) and use the SOAR tab. If demo cases were imported before this upgrade, prepare them manually. Already completed exercises retain their decisions.

~~~powershell
python -m unittest discover -s tests -p "test_*.py"
~~~

Release validation used a harmless loopback dashboard request. Wazuh emitted 110108 and PB-02 recorded one automatic run. The test case was manually closed as expected. Approval, decline, failure recovery and cancellation were tested with synthetic data.
