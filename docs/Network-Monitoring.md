# Network security monitoring · v1.4.0

## What the lab observes

| Rule | Source | Condition | What to verify |
| --- | --- | --- | --- |
| 110108 | Sysmon 3 | Initiated connection to 127.0.0.1 port 8443 | The initiating program may be a browser or local health check. A connection alone does not prove a login. |
| 110109 | Sysmon 22 | Name below .minisoc.test | Inspect the process and query result. A failed lookup still counts as a query. |
| 110110 | Suricata 9901401 | Exact HTTP URI /minisoc/health on port 8080 | Compare with the longer control URI. |
| 110111 | Suricata 9901402 | Exact DNS name probe.minisoc.test | Compare with control.minisoc.test. |

These are low-severity visibility tests. No traffic is blocked. The Windows agent observes the first two signals using the host event channel. The two Suricata signals come from a separate disposable container with networking disabled except for its own loopback. The exercise cannot see other containers, Wi-Fi clients or general browsing.

```mermaid
flowchart LR
  subgraph Windows
    S[Sysmon 3 and 22] --> A[Wazuh agent]
    J[Private EVE alert file] --> A
  end
  subgraph Isolated sensor
    T[Control and positive HTTP and DNS] --> L[Loopback] --> I[Suricata]
  end
  I -->|Validated alert lines only| J
  A --> M[Wazuh manager] --> D[Discover]
  M --> R[Local count report]
```

## Verified on the Windows lab

The final Windows test produced Sysmon events 3 and 22. Both record IDs matched their corresponding Wazuh alerts in the index. The isolated sensor reported no control alerts and detected both positive signatures. After forwarding, Wazuh indexed 9901401 under 110110 and 9901402 under 110111 for the Windows agent.

An early Sysmon profile filtered on the Initiated field and missed the loopback test. The released profile filters by destination address and port at collection. Rule 110108 and the local verification script check direction. This preserves the scope of the alert while letting the agent receive the connection record.

## Apply or restore

For a new installation follow [Setup](Setup.md). For a v1.3 upgrade use PowerShell 7 at the repository root. Check Docker Desktop and disk space first. Keep your existing private deployment folder and enrollment. Do not start a second stack.

1. Run `.\tests\Validate.ps1`. Back up the existing manager rule file and confirm that the endpoint still uses the original v1.3 Sysmon and Windows agent profiles. Do not replace customized policies.
2. In the original deployment, run `.\scripts\Lab.ps1 Rules`. If the running lab uses the older flat layout, copy only the new config/mini_soc.xml into that deployment's config folder and run `.\Lab.ps1 Rules` there. Wait for the agent to reconnect.
3. From the new checkout run `.\scripts\Upgrade-Endpoint.ps1` as administrator. The script checks the v1.3 agent XML, backs it up and installs the new event filters and local EVE input. Use `-From 1.2` only for the original marker-only profile.
4. To roll back run `.\scripts\Upgrade-Endpoint.ps1 -Restore` with the same source version, then restore the previous manager rules and reload them. Previously recorded events and local files remain.

## Verify the two paths separately

**Windows** — With the dashboard listening, run `.\scripts\Test-Network.ps1` as administrator. It opens a TCP connection to the localhost dashboard and requests a unique reserved DNS name. The resolver may receive this query. Confirm local event IDs 3 and 22 before checking Wazuh. No credentials are sent by the test.

**Suricata** — Docker builds the image from Ubuntu packages. The build needs internet access. The sensor runs offline, starts two separate capture sessions, and exits. The control must produce captured flows with zero alerts and the positive session must match both signatures. To test the engine alone run the first command. To deliver the two signatures to the local Windows agent use the second from an administrator session.

```powershell
.\scripts\Network-Sensor.ps1
.\scripts\Network-Sensor.ps1 -Forward
```

Forwarding appends alert lines only to `C:\ProgramData\MiniSOC\Network\eve.json`. A local pass does not establish manager ingestion. In Wazuh Discover choose `wazuh-alerts-*`, select the test window and filter on `agent.name:"MiniSOC-Win" AND rule.groups:mini_network`. Check the four rule IDs individually. If a native Suricata alert appears without its custom child, inspect parent 86601 and alert.signature_id.

## View the report

Run `.\scripts\Network-Report.ps1` to generate `evidence/network.html` from the last 5,000 lines of the current manager alert file. This snapshot shows counts only. It does not include archived alerts. If Docker is unavailable, `.\scripts\Network-Report.ps1 -Demo` creates a separate, clearly labeled synthetic preview. Never present that preview as live evidence.
