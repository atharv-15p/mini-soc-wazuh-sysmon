# Release notes

## v3.0.0 · Enterprise SOC Command Center

- Make the command center the dashboard landing page with active workload, ranked case filters, review actions and source freshness.
- Compare openings and closures by UTC event date across 7, 28 or 84 days. Select a day to inspect cases and track new arrivals since page load.
- Export a one-page aggregate PDF briefing for the selected period. Include a fictional sample, dashboard screenshot and guide.
- Preserve existing accounts, case history and loopback access. Restart the watcher and reopen the private launcher to upgrade.

## v2.9.0 · Security compliance and configuration management

- Treat Wazuh's missing score marker as Unrated so an unscored record cannot interrupt the Posture import.
- Add an optional Windows assessment profile with a backup and restore command.
- Show Wazuh benchmark results, framework mappings and guidance for the local MiniSOC-Win agent.
- Compare consecutive assessments of the same policy, preserve the latest 30 reports and flag stale data.
- Export filtered checks as CSV from the authenticated dashboard. See docs/Compliance.md for scope and limitations.

## v2.8.0 · Vulnerability management and security posture assessment

- Add the Posture dashboard with endpoint inventory coverage, severity distribution, reported CVSS scores and a searchable remediation queue.
- Import existing Wazuh records every 15 minutes. Keep the last complete report when the index is unavailable or incomplete.
- Track analyst notes and stages separately from imported findings. Preserve history for absent findings and reopen records that return.
- Include synthetic demo data, access checks and setup instructions in docs/Posture.md. No software changes or additional scanning are performed.

## v2.7.0 · Advanced case management and analyst collaboration

- Add the Case desk with analyst workloads, ownership filters, escalation status and first-response deadlines.
- Allow analysts and administrators to claim or reassign active cases, acknowledge alerts, add comments and resolve review requests.
- Attribute dashboard actions to the signed-in account. Reject stale case updates if another session or the watcher changed the timeline.
- Retain historical cases and apply response targets from their original opening times. See docs/Case-Management.md.

## v2.6.0 · Role-based access control and user management

- Require a named account for dashboard records and actions. The private launcher authorizes initial administrator setup only.
- Add viewer, analyst and administrator permissions, account disabling, role changes, password resets and session revocation.
- Record sign-ins, denied operations and dashboard changes in a local activity log.
- After upgrading, reopen Launch.html and create the first administrator. See docs/Access.md for the permission matrix and local security boundaries.

## v2.5.0 · Multi-endpoint monitoring and management

- Track Wazuh agent connections, including devices with no matching alerts. Show unknown status when inventory is unavailable or stale.
- Filter devices, assign local groups and importance, and inspect case history from the Endpoints view.
- Separate alert identities, risk groups, playbook lookbacks and anomaly training by endpoint. Preserve existing MiniSOC-Win cases.
- Keep existing localhost bindings and enrollment settings. See docs/Endpoints.md for deployment limits and verification.

## v2.4.0 · Machine learning–based anomaly detection

- Add a local five-nearest-neighbor detector with prior-day training, self-excluding calibration and a 30-day reference window.
- Show readiness, unusual cases, threshold comparisons and contributing differences in the Anomalies view.
- Include an isolated synthetic exercise for use before sufficient local history accumulates.

Live scoring requires 50 prior cases across at least seven UTC dates. Scores remain advisory. See docs/Anomaly-Detection.md for the model, limitations and validation.

## v2.3.0 · Security orchestration and automated playbooks

- Route new automatic cases through six local playbooks, capture evidence metadata and record each execution.
- Review high and critical cases before approving an isolated containment and recovery exercise. Decline, retry or inspect the run history.
- Track preparation time and run outcomes in the SOAR dashboard and download per-run JSON summaries.
- Handle up to one second of clock skew on newly written threat feeds and test the 48-hour expiry boundary.

Live verification linked a Wazuh loopback alert to a single PB-02 run. Approval and recovery tests used synthetic cases. See docs/SOAR.md for upgrade instructions and limitations.

## v2.2.0 · Advanced log search and threat hunting

- Search retained Wazuh and TCP cases by date, priority, level, source, rule, state, ATT&CK technique and indicator.
- Select a date on the activity timeline, inspect event history and save private filter sets.
- Load selected fields for matching alerts in the current manager log window on demand.
- Download all matching summaries as CSV or JSON. Indicator values and extra fields require explicit inclusion.

See docs/Threat-Hunting.md for search boundaries, sample hunts and upgrade instructions.

## v2.1.0 · Intelligent alert correlation and risk scoring

- Rank active investigations with explainable scores from 0 to 100. Preserve original cases, priorities and history.
- Group low-risk dashboard connections into ten-minute timelines. Suppress repeat low notifications within each eligible group.
- Show burst and seven-day volume comparisons, intelligence matches, DE-01 links and analyst false-positive counts.

The live queue grouped 15 low-priority loopback cases into one expandable investigation. All underlying records were preserved. See docs/Risk-Scoring.md for limits, weights and upgrade steps.

## v2.0.0 · Unified SOC management dashboard

- Open six views in one local app for operations, incidents, threat intelligence, ATT&CK, analytics and PDF reports.
- Search and filter incidents, review linked evidence, record decisions and close cases using the existing workflow.
- Enable the dashboard through the Windows watcher. A private launcher opens a loopback session with a fresh key at each start.
- Keep existing CLI commands, standalone reports and local case history.

See docs/Dashboard.md for setup, the offline demo and safe shutdown. The release preview contains synthetic data only.

## v1.9.0 · Advanced SOC analytics and reporting

- Explore 7, 28 and 84 days of case activity with daily and weekly charts, priorities, outcomes and top sources.
- Measure Windows event-to-alert delay, time to first manual response and closure duration with separate sample counts.
- Generate a local 28-day PDF on the first watcher pass each UTC day or on demand.
- Include a synthetic dashboard preview, sample PDF and automated tests for reporting.

See docs/Analytics.md for metric definitions, PDF setup and privacy guidance.

## v1.8.0 · MITRE ATT&CK mapping and detection engineering

- Add native Wazuh tags for T1059.003, T1059.001, T1136 and T1098.007. Show rule context in the incident queue and include an Enterprise Navigator layer.
- Link account creation and Administrators membership changes on the same agent within ten minutes. Raise the membership case to critical for review.
- Narrow the PowerShell exercise after observing a false positive from the parent command.

The repeat live run produced three process alerts, two technique tags and no extra wrapper alert. The account sequence was tested with synthetic events only. See docs/Detection-Engineering.md for evidence boundaries and rollout.

## v1.7.0 · Threat intelligence integration

- Enrich new Wazuh cases using exact domain, IP and SHA-256 indicators from a private watchlist.
- Optionally download IPsum level 3 daily and compare established public TCP peers locally. Keep only matches.
- Show matched indicators and their source in the incident dashboard. Route matches to high-priority review while preserving critical priority.

Live verification produced two DNS cases and one expected exercise match. The control had no match. Public IP matches were tested with synthetic data. See docs/Threat-Intelligence.md for setup, scope and removal.

## v1.6.0 · Automated incident response and continuous monitoring

- Enable a single per-user Windows watcher at sign-in with a local heartbeat and automatic retry after Docker read failures.
- Assign response playbooks to newly imported cases and record one overdue escalation after 5 minutes for critical cases or 15 minutes for high priority.
- Practice reversible containment in a disposable directory with a synthetic event and an inert file.

Two local dashboard tests produced two automatically triaged cases across a watcher restart. Timestamps and loopback destinations matched the exercise. Sysmon reported an unknown process image. Live containment and closure remain analyst decisions. See docs/Continuous-Monitoring.md for setup and removal.

## v1.5.0 · Incident response and notifications

- Track selected Wazuh alerts in a local SQLite queue with priority, investigation notes and closure outcomes.
- Send optional Windows notifications for new cases at or above a chosen priority.
- Review case timelines in a local dashboard and practice with a separate synthetic dataset.
- Follow response playbooks for endpoint, identity, Defender and network alerts.

The live dashboard connection test opened one case for rule 110108. A second sync created zero duplicates. See docs/Incident-Response.md for the exercise and polling limits.

## v1.4.0 · Network security monitoring

- Scope Sysmon connection events to the local dashboard port and DNS events to lab names.
- Add an isolated, on-demand Suricata exercise for HTTP and DNS with negative controls.
- Map the four signals to Wazuh rules 110108 through 110111. Generate a local HTML chart without raw payloads.
- Include upgrade and restore support for the unchanged v1.3 endpoint profile.

Verified all four rule IDs in the local Wazuh index, with zero alerts on the Suricata controls. See docs/Network-Monitoring.md for the collection boundary, validation commands and rollback. The sensor runs on demand and has no access to the host network.

## v1.3.0 · Enhanced endpoint monitoring

- Collect selected Windows Security, Application, Sysmon and Defender events.
- Add account creation, local administrator membership, Defender and Application test rules (110104–110107).
- Monitor one lab folder for changes and enable scheduled system inventory.
- Add an upgrade path for the original lab, configuration backups, rollback and safe validation.

Read docs/Endpoint-Monitoring.md before upgrading. Existing agents require explicit configuration changes. Live checks verified the Application warning, file creation, modification and deletion, system inventory and the original three markers. The account, group and Defender rules were tested offline only. Raw records and inventory remain private.

## v1.2.0 · Repository organization and automated checks

- Find the setup guide in docs/Setup.md, operational tools in scripts/ and verification tools in tests/. Run commands from the repository root.
- Browse the navy and mint screenshots, architecture diagram and demo under assets/.
- Review the MITRE ATT&CK context for the two shell tests and the limitations of the Findstr exercise.
- Run offline syntax, rule and documentation checks locally or through GitHub Actions.
- Original project files now carry the MIT license, copyright 2026 Atharv.

Existing installations can keep their current deployment folder. Avoid starting a second stack against the same ports.

## v1.1.0 · Navy and mint dashboard

Individual project by **Atharv**.

- Match the Wazuh dashboard and alert reports to the Mini SOC banner.
- View four refreshed screenshots and a 42-second walkthrough of the verified test run.
- Apply the theme with `.\Lab.ps1 Theme` on an existing running lab. Restore the default dashboard with `.\Lab.ps1 StockTheme`.

Extract the ZIP and follow SETUP.md for a new deployment. The dashboard theme targets Wazuh 4.14.5. The detection rules and the original test results are unchanged.

## v1.0.0 · Mini SOC with Wazuh and Sysmon

Individual project by **Atharv**.

- Deploy a single-node Wazuh 4.14.5 stack and enroll a Windows endpoint with Sysmon.
- Exercise three custom rules with harmless commands and verify a negative control by process GUID.
- Review the architecture, four screenshots, 42-second walkthrough, false-positive notes and incident timeline.

The project ZIP contains the source, configuration templates, documentation and demo. Extract it and start with SETUP.md. Windows x64, PowerShell 7, Git and Docker Desktop are required. The endpoint installer requires administrator access. Runtime credentials, certificates, installers and raw logs are excluded.
