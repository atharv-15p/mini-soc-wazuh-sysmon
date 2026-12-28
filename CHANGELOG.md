# Release notes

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
