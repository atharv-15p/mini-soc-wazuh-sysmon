# Enterprise SOC Command Center

## Start a shift

Open [the dashboard](Dashboard.md#open-an-enabled-dashboard) and sign in. The command center uses the existing local watcher and case database. The lab remains bound to this computer. After upgrading, restart the watcher and reopen the private launcher. Existing sessions end when the watcher restarts.

1. Check the watcher indicator and snapshot time. The browser polls every 30 seconds. If the watcher loses its manager connection, stored cases remain accessible. A failed browser refresh leaves the last displayed values on screen and shows a disconnected warning.
2. Select **High or critical** or **Overdue** to narrow the priority list. Open a case to review the endpoint, contributing risk factors, timeline and assignment. **New since opening** appears when the watcher adds cases after this page first loads. Reloading the page resets that counter.
3. Review **Security coverage**. Open the corresponding module to check [endpoint connectivity](Endpoints.md), [reported findings](Posture.md), the [local benchmark](Compliance.md) or [anomaly scores](Anomaly-Detection.md). Reported findings and incident cases have separate counts. Missing scores and unavailable sources display a dash. Stale values keep their warning.
4. Use **Review queue** to open [escalated or unassigned cases](Case-Management.md), [playbook reviews](SOAR.md) or intelligence matches. The approval count includes pending requests. The playbook review view also lists failed runs for retry. The intelligence shortcut opens the full match history.
5. Choose **Briefing PDF** to download the selected reporting window. Keep real exports private. [Preview a synthetic example](../assets/demo/briefing-sample.pdf).

## Read the numbers

- **Active** includes all cases except closed ones. The urgent count uses assigned priority. The list sorts by the existing [risk score](Risk-Scoring.md), breaking ties by newest case ID. **Overdue** counts active cases awaiting a first response past their deadline. These groups can overlap.
- **Priority findings** counts high or critical Wazuh findings in the most recent posture report. An exception remains counted. **Compliance** summarizes the local agent only. **Anomalies** counts unusual active cases among those with a saved model result.
- The activity chart counts openings and closures separately by UTC date, including the current partial day. An older case closed today contributes to today's closures. A case opened and closed on the same day appears once in the selected list and contributes to both bars. Select the same day again to clear the selection.
- The 7, 28 and 84-day controls apply to activity and the briefing. Workload, risk, approvals and coverage always reflect the current snapshot. The Analytics module separately measures outcomes of cases opened during its window.

## Reports and access

All signed-in roles can download a briefing. The server renders a fresh snapshot into memory using the [report dependencies](../requirements-reports.txt). The PDF includes daily volumes, workload totals and coverage indicators. It excludes notes, usernames, endpoint names, software names and indicators. It does not create a report in the watcher folder. Use **Reports** for the existing dated analytics PDFs.

The [demo workspace](Dashboard.md#try-it-without-docker) keeps synthetic cases separate. This project combines local monitoring and reporting for a lab. It does not add network access or a hosted multi-tenant service.
