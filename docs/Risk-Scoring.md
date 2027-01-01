# Alert correlation and risk scoring

Open the [unified dashboard](Dashboard.md) and choose **Risk queue**. The overview shows the top four active investigations. Both views rank by the highest score in the investigation, breaking ties by most recent alert. The queue spans all active cases regardless of the chart date range.

![Synthetic investigations ranked by risk](../assets/screenshots/risk-queue.png)

## Review a group

Select **Expand timeline** to see the original alert times, priorities, case IDs and scores in chronological order. Select a case for its history and scoring factors. Use **Incidents** for the full ungrouped list, including closed cases. Status updates always apply to one original ticket.

The only grouped signal is rule 110108 on the single monitored MiniSOC-Win endpoint, a connection to the lab dashboard at 127.0.0.1 port 8443. It must have low priority, a score under 25, no indicator matches and the same open or investigating status as its peers. Each group spans at most ten minutes from the first eligible alert. Intervening activity cannot extend that window. A group means similar observations, not proof of a common process. The group can change when its members change state.

All other alerts stay separate, including elevated risks, TCP reputation matches, unrelated DNS activity and account changes. [DE-01](Detection-Engineering.md) still links account creation to an Administrators membership event using the same agent and SID.

## Scoring model

The deterministic weights below are lab defaults. They are not a calibrated probability of compromise. The dashboard computes scores from the current case history without changing Wazuh severity or stored case priority.

| Signal | Points |
|---|---:|
| Wazuh case | Rule level × 4 |
| Local TCP case instead of a Wazuh case | 25 |
| At least one non-exercise indicator match | +30 |
| DE-01 membership case | +35 |
| 5–9 same-rule events in the preceding ten minutes, including this one | +8 |
| 10 or more in that window, replacing the +8 | +12 |
| At least five same-rule events on the UTC date and at least triple the previous seven-day mean | +10 |
| Analyst-confirmed closure, visible in case history only | +25 |

The priority floor is 0 for low, 25 for medium, 50 for high and 75 for critical. The final score cannot exceed 100. Bands are low 0–24, medium 25–49, high 50–74 and critical 75–100. A level 3 dashboard connection in a burst of 15 earns 12 base points and 12 burst points for a peak score of 24 when no baseline adjustment applies.

The baseline requires at least one case on each of the seven UTC dates before the event date. Days with other rules but no matching events count as zero for this rule. An entirely empty date disables the adjustment. Activity counts include exercises and closed cases. Local TCP observations do not receive burst or baseline points. Scores can change when late data arrives. The baseline is a volume comparison and cannot verify uninterrupted monitoring.

## Notifications and feedback

The watcher uses the score band for newly imported notifications. Only the first low case in an eligible group can request a notification. The normal high notification threshold already excludes low alerts. Repeated polls do not notify again for old cases. No elevated case is grouped. Existing overdue escalation timers still follow stored priority. A change to the displayed score alone does not trigger retrospective notifications.

Close a reviewed false positive with the **false-positive** outcome. The queue totals these decisions by rule across all dates. Review the signal and retest its controls before changing a rule. Feedback does not silently lower future scores or disable detections.

## Upgrade and validate

From an existing v2.0 installation, stop the old watcher and wait for stopped status. Start it again from the updated checkout. Reopen the private launcher because the dashboard port and key change on restart.

~~~powershell
python scripts/response.py stop
python scripts/response.py status
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py dashboard open
~~~

For a new installation follow the [dashboard setup](Dashboard.md). No new dependencies are required. Run the focused tests with `python -m unittest discover -s tests -p test_risk.py`. They cover thresholds, grouping boundaries, notification selection, baseline readiness, exclusions and score caps. The browser exercise also checks the expanded timeline and individual score details. Live validation preserved all underlying cases.
