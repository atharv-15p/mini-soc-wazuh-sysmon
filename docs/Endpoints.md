# Multi-endpoint monitoring and management

The watcher reads the local Wazuh manager's agent list on each pass, usually every 30 seconds. A connected agent appears even if it has never generated a case. Manager ID 000 is excluded.

## Open the inventory

From the repository root, run the following commands with the [watcher](Continuous-Monitoring.md) running and the dashboard enabled.

```powershell
python scripts/response.py status
python scripts/response.py dashboard open
```

1. Choose **Endpoints** and compare the list with the manager output below.
2. Filter by connection state or search by ID, name, group or importance. Select a device to see its cases. Urgent means an active high or critical case.
3. Set a group such as Engineering and choose Standard, Important or Critical. Save settings and refresh to verify. Groups accept up to 40 letters, digits, spaces, dots, hyphens and underscores.
4. Open a case and confirm its endpoint. Search for the same ID and name in Incidents or Threat hunting. Anomalies offers separate models for devices with history.

```powershell
docker exec minisoc-wazuh.manager-1 /var/ossec/bin/agent_control -l
```

**Active** reflects the manager's connection status. Check alert delivery separately using the [marker exercise](Setup.md#verify-evidence). **Not listed** preserves history for a device absent from a successful inventory. **Unknown** covers failed reads, unrecognized states or a snapshot over two minutes old. Look at the watcher heartbeat before interpreting missing alerts.

## Adding devices

The dashboard automatically discovers agents already enrolled on this manager. For another physical machine, the default [lab](Setup.md) binds agent ports to localhost. A separate, authorized private connection to the manager is required before enrollment. Keep the management dashboard private. Use a unique agent name and the appropriate event collection profile, then check for Active and verify a marker from that device. The supplied Windows installer targets the original laptop.

Management covers local labels and case review. This release does not enroll, remove, reconfigure or isolate remote devices. Group and importance labels do not change scoring or playbook behavior.

## Data and upgrade behavior

- On first use the database assigns legacy cases and laptop TCP observations to 001:MiniSOC-Win, the original lab identity. Back up the stopped watcher's evidence/response folder before upgrading. Preserve the original agent ID and name. Re-enrollment under a different identity starts a separate history. Reusing both identifiers merges histories.
- The manager alert tail covers the latest 5,000 lines and rules 110101–110111. High volume or downtime can cause gaps. Agent names use ASCII letters, numbers, periods, underscores and hyphens. Event IDs are scoped to agent ID and name.
- Risk bursts, identity sequences, playbook counts and anomaly training stay separate per device. Each model requires 50 prior cases across seven active UTC dates. Reports and overview totals combine all devices.
- Keep the local database, private launcher, agent names and case exports out of public repositories. The README image uses synthetic devices.

## Reproduce the automated checks

Run `python -m unittest discover -s tests -p test_fleet.py`. The tests simulate overlapping events, inventory loss, label validation, historical upgrades and separate training sets without contacting live agents.
