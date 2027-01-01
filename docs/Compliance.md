# Windows security configuration assessments

## Enable or restore the lab profile

The base endpoint template keeps assessments disabled. On the existing MiniSOC-Win lab machine with the bundled Windows 11 policy, run the following from the repository root in an administrator PowerShell 7 window.

```powershell
.\scripts\Assessment.ps1
```

The script validates the lab identity and disabled assessment block, saves the original ossec.conf beside it as ossec.conf.before-minisoc-sca and restarts WazuhSvc. Wazuh runs its installed assessment policy at startup and every 12 hours. The script leaves Windows security settings, Sysmon and Wazuh enrollment unchanged. See the [Wazuh assessment settings](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/sca.html).

To restore the backed-up profile, run the following in an administrator PowerShell 7 window. The script refuses to overwrite unrelated changes. This also restarts the agent. Existing reports remain in local storage.

```powershell
.\scripts\Assessment.ps1 -Restore
```

## Review a report

1. Open the [dashboard](Dashboard.md) and sign in. Select **Compliance** and confirm the endpoint, benchmark name, assessment time and import time. Times are UTC.
2. Filter by result or framework. Search titles, check IDs or mapped references. Expand a check to read the guidance supplied by the installed policy. Evaluate applicability and change approval before acting.
3. Choose **Download CSV** for the visible selection. Reset filters to export the full assessment. The file contains the benchmark score, check results, prior outcomes where comparable, mappings and guidance. All signed-in roles have read and export access.
4. After a separately approved change, compare the next completed report. **New failures** includes checks that changed to failed. New passes include changes to passed. A check must have the same ID and title to be comparable. Changes to the benchmark identity, name or policy hash start a new baseline.

The first report establishes the baseline. The displayed percentage comes from Wazuh. Review passed, failed and not applicable counts separately. Framework tags describe references in the benchmark. They do not establish legal compliance or certification. Some enterprise recommendations may be unsuitable for an individual laptop.

## Data boundaries and troubleshooting

The watcher reads the local Wazuh manager's existing agent 001 assessment tables in read-only mode after confirming that 001:MiniSOC-Win is active. This integration targets the bundled cis_win11_enterprise policy and the lab manager database layout. It does not aggregate other agents or policies. A manager schema change may require an importer update.

The watcher checks for completed results on startup and approximately every 15 minutes, retrying unavailable sources after five minutes. It keeps up to 30 distinct completion times locally and displays the five most recent scores. It imports the latest available snapshot, so assessments completed between imports may be skipped. The last successful assessment remains visible with a warning after a failed read, a gap of over 20 minutes between imports or an assessment age over 24 hours. Partial totals and older results cannot replace the baseline.

If no report appears, check the Wazuh agent connection, the installed policy and Docker Desktop. Allow the agent to finish its first run. The browser Refresh button reads the local cache. It does not trigger a scan.

Use the [demo dashboard](Dashboard.md) to compare two fictional reports. Run `python -m unittest discover -s tests -p test_compliance.py` to test snapshot validation, history limits and drift without accessing the live manager.
