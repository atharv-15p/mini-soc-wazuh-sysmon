# Advanced log search and threat hunting

Choose **Threat hunting** in the [local dashboard](Dashboard.md). Search all retained case events, including closed cases and individual members of grouped investigations. Results are ordered by observation time, newest first.

![Hunt view with generated example events](../assets/screenshots/hunt.png)

## Search scope

The default search covers the local case database for selected Wazuh alerts across [endpoints](Endpoints.md) and matching TCP observations. It can run while the manager is offline. It does not search the entire Wazuh index, raw packet captures, all Windows logs, analyst notes or command lines.

**Load recent fields** requests the last 5,000 lines of the active manager alert log. The local server checks the agent name, Wazuh alert ID and rule against existing tickets. Where available it returns the Windows event ID, executable basename, source or destination IP, DNS name, HTTP host and SHA-256. These additional fields appear in the case drawer and search results can match them. This lookup does not create new cases, retain raw logs or contact an external service.

The extra fields remain in the current tab until reload. Click Load recent fields again to refresh them. A saved search stores filters only. Load the fields again when repeating a search that depends on them. Older records may have rotated out, and some events never contained those fields. No match is inconclusive outside the available data.

## Filters

| Control | How it works |
|---|---|
| Search events | Case-insensitive substring search. All space-separated terms must match somewhere in the event, including title, case or event identifier, rule, ATT&CK name or tactic, outcome, indicator source and loaded fields. |
| Exact indicator | Compare a full IP, DNS name or SHA-256 to retained matches or loaded fields. Case and one trailing DNS dot are ignored. Use the displayed IP format. |
| From and Through | Inclusive UTC observation dates. Click a bar to select one date with activity. |
| Priority and minimum level | Priority is the current case priority. Minimum level uses the original Wazuh level and excludes local TCP snapshots. |
| Rule and ATT&CK | Select a retained rule ID or one of the [mapped techniques](Detection-Engineering.md). |
| State and source | Limit results by workflow state and Wazuh or TCP origin. |

All controls combine with AND. **Clear filters** resets the query. Select an event to inspect its timeline, indicators and risk factors. Search itself makes no case changes.

## Three starting hunts

1. **PowerShell exercises.** Set ATT&CK to T1059.001 and search for `PowerShell execution`. Review lab markers and their outcomes before drawing conclusions.
2. **Dashboard traffic.** Load recent fields, choose rule 110108 and enter `127.0.0.1` as the exact indicator. Compare UTC dates with the [risk queue](Risk-Scoring.md). The queue groups some events and does not require enrichment.
3. **Account changes.** Search for `DE-01` to find correlated membership changes. Open the case and inspect the linked creation event. The lab can have zero such cases.

## Save and export

Give a search a name and select **Save search**. Choose it from **Saved hunts** after reloading. Reusing a name requests confirmation. Delete saved removes the named filters only. Demo and live databases stay separate. Names and values are private plaintext in local SQLite, so avoid putting secrets into queries.

CSV and JSON downloads include **all filtered results**, even across pages. Fields include case ID, UTC observation time, rule, level, Wazuh alert reference, priority, risk, outcome, technique and linked case when present. TCP references containing an IP are omitted. Analyst notes and raw logs are excluded. The optional checkbox adds matched indicators and any loaded event fields. These files are case summaries, not original forensic logs. Downloads may be outside the ignored evidence folder. Review them before sharing.

## Upgrade and verify

From v2.1, keep the same repository and evidence folder. Stop the watcher, confirm stopped status, then enable it and reopen the private launcher.

~~~powershell
python scripts/response.py stop
python scripts/response.py status
pwsh -NoProfile -File scripts/Monitor.ps1 Enable
python scripts/response.py dashboard open
~~~

No extra dependency is required. For a fresh install follow the [dashboard setup](Dashboard.md). The offline demo supports saved filters, timelines and exports. It deliberately disables live manager lookups.

Browser verification used generated cases to test pagination, multiple filters, persistence, timeline selection and CSV/JSON privacy. Live checks compared the queue count and technique filter against SQLite and verified loopback enrichment without changing any cases.
