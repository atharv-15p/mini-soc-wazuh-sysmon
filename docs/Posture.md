# Vulnerability management and endpoint posture

## Open the dashboard

Start the [lab](Setup.md) and [dashboard watcher](Dashboard.md). Run `python scripts/response.py dashboard open` and sign in. Create the first administrator from the private launcher if needed. Select **Posture**.

1. Check the last successful import in UTC. Review connection status and indexed package counts by endpoint. Select a device to filter the queue.
2. Filter by CVE, package, version, severity or review stage. Open a CVE to see package details and the first and most recent times the watcher imported that record.
3. Compare the reported product and version with the installed software and the vendor's current advisory. Record an approved change reference or review date. The stage suggestions are generic guidance.
4. After a change, use **Awaiting verification**. Check the installation and confirm that a new inventory reached Wazuh. **No longer reported** includes findings absent from the last complete import. Absence alone cannot confirm a fix.
5. Review exceptions periodically. They stay in the reported counts. A returning finding reopens with its prior history. Package version changes create separate records.

## Scope

This view assesses connected agents, package inventory availability and existing Wazuh findings. It displays Wazuh severity, base score and score version as supplied. Missing scores appear as Unrated. Package totals count indexed rows, which can include multiple versions. A finding is grouped by agent ID and name, CVE, package name, version and architecture.

The default [endpoint configuration](../config/endpoint.xml) schedules inventory every 12 hours and disables Security Configuration Assessment (SCA). This release leaves those settings unchanged. Use the separate [Compliance view](Compliance.md) for the optional Windows benchmark. The Posture view does not evaluate security benchmarks, calculate an overall compliance percentage, run additional scans or install patches. An active connection and a recent import cannot guarantee that endpoint data is current.

## Review permissions

[Viewers](Access.md) can read findings and history. Analysts and administrators can select Open, Reviewing, Planned, Awaiting verification or Exception and save a 1–500 character note. Use sanitized references. Each update records the signed-in account and time. If someone else changes the record, close the detail panel, refresh and check the latest history before retrying.

## Import health and privacy

The watcher reads existing package and vulnerability state reports through the local manager using its configured indexer credentials and certificate checks. It requests only agent identifiers for package counts. For vulnerability records it also requests package identity, CVE, severity, score and evaluation status. It stores these fields and review history in the local cases database. No external CVE lookup is required. Keep live data and screenshots private.

The first import runs on watcher startup and repeats about every 15 minutes. Dashboard refresh reads the cached snapshot. A failed import triggers a retry after about a minute. Failure or a snapshot older than 20 minutes marks the display stale. Missing indexes, timeouts, partial results, malformed required fields or more than 5,000 records in either report prevent replacement of the snapshot. Verify Docker Desktop, the local manager, indexer and inventory forwarding before interpreting missing data.

## Validation

Use the [demo workspace](Dashboard.md) to try the filters and record a review with fictional CVE-0000 training entries. Run `python -m unittest discover -s tests -p test_posture.py` for isolated import and lifecycle checks.
