# Dashboard access and user management

## First sign-in

Run `python scripts/response.py dashboard open` from the project root after [enabling the dashboard](Dashboard.md). Alternatively, open evidence/response/Launch.html. The private launcher authorizes the first account. The browser address alone cannot complete setup.

1. Select a username of 3–32 letters, digits, underscores, hyphens or periods, beginning with a letter or digit. Names are case-insensitive.
2. Choose a unique 15–128 character password and confirm it privately. Save it in your password manager. The first user becomes administrator.
3. Select your username in the header. For a solo lab, this account is sufficient. To test another role, create a separate account and sign in through a private browser window. The demo workspace uses a separate account database.
4. Choose **Sign out** when finished. After a watcher restart reopen the launcher.

## Permissions

| Dashboard operation | Viewer | Analyst | Admin |
| --- | --- | --- | --- |
| Review all endpoints, cases, notes, saved hunts and playbooks | Yes | Yes | Yes |
| Search stored cases, export visible data and download existing reports | Yes | Yes | Yes |
| Change own password and sign out | Yes | Yes | Yes |
| Assign cases, comment, acknowledge and escalate | No | Yes | Yes |
| Download aggregate command center briefings | Yes | Yes | Yes |
| Read benchmark results and export filtered checks | Yes | Yes | Yes |
| Read reported findings and remediation notes | Yes | Yes | Yes |
| Update remediation stages and notes | No | Yes | Yes |
| Update incidents and run or approve lab playbooks | No | Yes | Yes |
| Save or remove shared hunts, request live context and generate reports | No | Yes | Yes |
| Change endpoint labels | No | No | Yes |
| Manage other users and view recent activity | No | No | Yes |

The dashboard checks permissions on the server. Users share the same case queue. Access applies across all endpoints. An analyst can approve their own lab exercise.

## Manage accounts

From **Account**, create a user, choose their role and give them their initial password privately. Ask them to change it on first use. **Save role**, **Reset password**, **Disable** and **Sign out all** revoke the target account’s existing sessions. Disable retains its history. Enable restores sign-in. Administrators cannot disable or demote themselves. A password change requires the current password and ends all sessions for that account.

Sessions expire eight hours after sign-in or when the watcher restarts. The browser stores a token in tab session storage. Revocation blocks subsequent requests. An open tab may continue to display prior data until the next refresh. Eight failed credential checks within a minute temporarily pause login across this local dashboard. Sign-in resumes as failures age out.

If locked out, ask another administrator to reset your password. There is no password recovery link or default password. Keep a protected backup of the stopped watcher’s access database and retain the corresponding administrator credentials. Restoring a previous database also restores its previous passwords and permissions.

## Scope and records

The watcher stores accounts and activity in evidence/response/access.sqlite3. Passwords use PBKDF2-HMAC-SHA256 with independent random salts and 600,000 iterations. The account page displays the latest 100 activity entries in UTC. Entries include sign-ins, failed credential checks, changes to accounts, denied operations and successful dashboard actions. The log excludes passwords, session tokens and case notes. It does not track every page read, CLI operation or local file access. Entries persist beyond the displayed window.

This is a loopback lab. Windows file access, the command line, offline HTML, Wazuh and exported reports remain outside dashboard access control. Anyone who can modify the local database or program files can alter these controls. Protect the evidence folder and backups. Never publish a real launcher or credential database.

Run `python -m unittest discover -s tests -p test_dashboard.py` to check the permission boundaries in disposable workspaces.
