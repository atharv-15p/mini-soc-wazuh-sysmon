# Case desk

## Work a case

Open the [local dashboard](Dashboard.md), sign in and select **Case desk**. On first use, [create your administrator](Access.md). A single account can use **Assign to me**, **Mine**, comments and escalation review.

1. Choose **Unassigned**, **Overdue** or **Escalated**. Select a workload bar to see one person's active cases. Counts above the table always cover all active cases.
2. Open a case. Choose **Assign to me** or select an enabled analyst or administrator and choose **Save owner**. Select **Unassigned** to return a case to the shared queue. Reassign cases marked inactive after an account is disabled or loses its analyst role.
3. Choose **Acknowledge** when you begin reviewing the alert. Record evidence and handoff instructions with **Post comment**. Keep notes under 501 characters and omit credentials and personal identifiers.
4. For another review, enter a reason and choose **Escalate**. A reviewer can enter findings and choose **Resolve escalation**. This clears the review flag. Change case status separately using the investigation form. Closing requires an outcome and removes the case from the active queue. Find closed cases under **Incidents**.
5. When another person updates a case, choose **Refresh case** and review their changes before resubmitting. The dashboard checks the latest timeline entry on every case write.

Viewers can read the shared queue and timeline. Analysts and administrators can update any active case. Ownership indicates responsibility and does not restrict access. The shared queue is local to the dashboard on this computer. Manual escalation records a review request in the queue without sending external messages or changing device settings.

## First response

The first response is an acknowledgement or manual status change. Automatic triage, correlations, assignments, comments and escalation reviews do not count. Times are UTC. The timer starts at local case opening and uses the current priority. Historical cases retain their original opening times and may already be overdue on upgrade.

| Priority | Target | Automatic notification eligibility |
| --- | --- | --- |
| Critical | 5 minutes | Yes |
| High | 15 minutes | Yes |
| Medium | 1 hour | No |
| Low | 4 hours | No |

**Pending** and **Overdue** are unanswered cases. **Met** and **Late** describe the first response relative to the deadline. **Unknown** means the opening time is unavailable. A late response clears the outstanding deadline while preserving the missed target. These are local lab defaults, not contractual commitments.

The [watcher](Continuous-Monitoring.md) separately checks automatically triaged high and critical cases still under investigation. It requests one local notification after the threshold unless already acknowledged or escalated. It measures time from automatic triage. Windows controls delivery.

## Verify collaboration

Use the [demo workspace](Dashboard.md) and create a second analyst in Account. Sign in to the same dashboard in a separate private window. Open the same case in both windows, assign it in one and attempt a comment in the other. Expect a conflict notice. Refresh the case, submit the comment, then verify both names in the timeline. Older case events and CLI actions have no dashboard author.

The watcher stores case history and action metadata in the local cases database. Offline HTML can contain comments. Restrict Windows access to evidence, backups and exports. Keep them out of source control.
