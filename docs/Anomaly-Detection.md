# Machine learning for unusual case activity

Choose **Anomalies** in the [local dashboard](Dashboard.md). The watcher compares newly observed cases with earlier activity using a five-nearest-neighbor model. This is an advisory signal. It never changes Wazuh levels, case priorities, risk scores, Windows notifications or SOAR actions.

![Synthetic model exercise with the threshold and held-out cases](../assets/screenshots/anomaly.png)

## Read the dashboard

- **Collecting history** means the current window has fewer than 50 cases or fewer than seven dates with cases. There are no live scores until both conditions hold. Seven elapsed days alone are insufficient.
- **Ready** means the watcher can score eligible cases observed on the current UTC date. The 30-day reference ends at midnight before that date. Reference counts can fall as old records leave the window.
- **Check watcher** means the last model check is stale or failed. Review watcher status and last successful Wazuh read separately. Scoring uses the local queue even during a Docker outage.
- **Unusual** means distance strictly exceeded the reference threshold. Select a bar to inspect a result, filter the table to unusual observations and open a case to compare it with the underlying evidence.

The chart shows the latest 20 stored scores, oldest first. Its dashed line represents a ratio of one. The table lists all scored cases newest first. Distance and threshold are unitless. A result at twice the threshold does not imply twice the risk. Investigate the activity in [Threat hunting](Threat-Hunting.md) and check authorized lab work before assigning an outcome.

## Try it immediately

Select **Run synthetic exercise**. This uses 140 generated reference cases across 14 dates and ten separate observations. It runs locally in memory, even when the real watcher is collecting history. Select **Back to case data** to leave the exercise.

The deterministic exercise flags one unfamiliar overnight event and six repeated connections. Two routine examples and the first connection in the burst fall within range. These designed examples demonstrate behavior. They cannot estimate detection accuracy on your laptop.

## Model and thresholds

The [implementation](../scripts/anomaly.py) uses the Python standard library. Each watcher pass considers stored cases observed during the previous 30 complete UTC dates. For more than 256 reference cases, it samples 256 evenly spaced positions in chronological order. Readiness counts active dates across the full reference window. The sample limit bounds the cost of the pairwise comparisons.

For each pair, sum the following squared-distance contributions and take the square root.

| Feature | Contribution |
|---|---|
| Rule ID | 0.5 for different IDs, zero for the same ID. Local TCP matches use rule 0 |
| Alert level | Squared level difference divided by 225 |
| UTC minute of day | Squared chord distance on a unit circle divided by eight. Midnight wraps around |
| Same-rule burst | Squared difference of log(1 + preceding same-rule cases) divided by nine |
| Total volume | The same calculation over preceding cases of all rules |

The two counts include the preceding ten minutes, excluding the candidate. Tied timestamps use case ID order. The score is the mean distance to the five nearest reference cases. Calibration scores each reference case against the others, excluding itself. The cutoff is the larger of 0.10 and the nearest-rank 95th percentile of calibration scores. The dashboard shows up to two features with the largest mean squared contributions. These are descriptive differences, not causal explanations.

The watcher uses observation timestamps. It scores current-day cases once when ready and skips future timestamps. Existing scores keep their original threshold after the baseline shifts. It does not retrospectively score earlier dates missed during downtime. Case outcomes do not influence training. Routine exercises, noisy detection rules or repeated unwanted activity can become common in the reference data. Review the alert sources before drawing conclusions.

## Upgrade and privacy

From an existing v2.3 installation keep the evidence folder in place. Stop the old watcher, wait for stopped status, then enable the updated watcher and open its new launcher.

~~~powershell
python scripts/response.py stop
python scripts/response.py status
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py dashboard open
~~~

For a new installation follow the [setup guide](Setup.md). No additional ML package, API key or cloud account is required. The model reads only the case number, observation time, rule ID and level. Model readiness, distances, thresholds and differences stay in the existing private SQLite database under evidence. The training vectors live in memory. The watcher continues normal monitoring if the model fails.

~~~powershell
python -m unittest discover -s tests -p "test_*.py"
~~~

Tests cover minimum history, date boundaries, reference size, ten-minute bursts, self-exclusion, replay, isolation from live actions and the authenticated synthetic exercise.
