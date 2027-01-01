# Lab safety and data handling

SOAR decisions are available to the current dashboard session. A valid launcher grants approval access. Only the fixed, isolated marker exercise runs on approval. Downloaded JSON includes case references and timing information. Keep it private. See [SOAR safety limits](docs/SOAR.md#metrics-and-limits).

Saved hunts can contain private identifiers. The optional manager lookup returns selected event fields to the authorized browser tab. Reload to clear them. CSV and JSON downloads may be outside the project. Keep them private and review the [export scope](docs/Threat-Hunting.md#save-and-export) before sharing.

The optional [local dashboard](docs/Dashboard.md#local-security-and-shutdown) creates a private Launch.html file inside evidence. Treat it as a credential. The launcher permits initial administrator registration. [Dashboard roles](docs/Access.md) govern dashboard requests only. Keep this server on loopback and restrict Windows access to the project, credentials, evidence, backups and downloaded PDFs.

Use a clean Windows lab endpoint that you control. Review the scripts before granting administrator privileges. The endpoint installer adds two persistent services and restricts log collection for this exercise. The stack uses upstream example credentials and publishes ports only on loopback. Other users and processes on the same machine may still reach them. Do not expose these services to a network.

The [Posture dashboard](docs/Posture.md) displays software versions, endpoint names and review notes to all dashboard roles. Restrict the evidence database, backups and screenshots. The manager uses its existing indexer identity for fixed read requests. Keep the Docker host and manager configuration private.

[Compliance](docs/Compliance.md) reports can reveal host configuration and policy gaps. All signed-in dashboard roles can read and export the assessment. Keep reports, the local evidence database and the agent configuration backup private. The dashboard displays guidance as text and never executes it.

## Before sharing files

The optional [threat intelligence watcher](docs/Threat-Intelligence.md) compares public remote IPs across established Windows TCP connections, including applications outside the lab. It retains matching addresses in the local database and dashboard. Daily feed downloads contact raw.githubusercontent.com over HTTPS without sending observed indicators. Keep the entire evidence folder private, including watchlists and feed data.

The Windows DNS test uses a reserved name that may reach the configured DNS resolver. Sysmon may record process and user details on matching events. The isolated Suricata exercise does not mount the Docker socket, capture the host interface or publish ports. Keep EVE JSON, packet captures and generated reports private.

The enhanced profile can record command arguments, account identifiers, device details, software versions and application error messages. File integrity monitoring is limited to the lab folder with content diffs disabled. Windows, the local agent and Docker volumes may retain data after rollback. Use only on an authorized endpoint. Review the [collection scope](docs/Endpoint-Monitoring.md) first.

- Keep `.lab/` private. It holds downloaded software, configuration, passwords, certificates and keys.
- Keep `evidence/` private. Raw alerts and Windows logs can identify accounts, hosts and commands.
- Inspect images before copying them into `assets/screenshots/`. Check browser tabs, user names, IP addresses, command arguments and file paths. Existing screenshots contain lab timestamps, process identifiers and software paths.
- Check `git diff --cached --name-only` and `git diff --cached` before each commit. Git ignore rules do not protect files already tracked.

If a credential is exposed, revoke or rotate it promptly. Removing it from a later commit leaves earlier history intact. Avoid posting secrets or raw logs in public issues.

## Third-party software

The setup downloads Wazuh and Microsoft Sysmon separately. Review the [Wazuh Docker repository](https://github.com/wazuh/wazuh-docker/tree/v4.14.5) and [Sysinternals license](https://learn.microsoft.com/sysinternals/license-terms) before deployment.
