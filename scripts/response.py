"""Local Mini SOC case queue. Only selected alert metadata leaves memory."""
import argparse
from datetime import datetime, timezone
from html import escape
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from tempfile import NamedTemporaryFile, TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1] / "evidence"
TITLES = dict(enumerate([
    "Shell marker", "PowerShell marker", "Text search marker", "Account created",
    "Administrators membership changed", "Defender detection", "Application marker",
    "Dashboard connection", "Lab DNS query", "Suricata HTTP marker", "Suricata DNS marker"
], 110101))
STATES = {"open": ("investigating",), "investigating": ("contained", "closed"),
          "contained": ("recovered",), "recovered": ("closed",), "closed": ()}
OUTCOMES = ("expected", "false-positive", "confirmed")
RANK = ("low", "medium", "high", "critical")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def database(folder):
    folder.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(folder / "cases.sqlite3")
    db.row_factory = sqlite3.Row
    db.executescript("""
      CREATE TABLE IF NOT EXISTS cases (
        id INTEGER PRIMARY KEY, event TEXT UNIQUE, observed TEXT, rule INTEGER,
        level INTEGER, priority TEXT, state TEXT DEFAULT 'open', outcome TEXT);
      CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY, ticket INTEGER, stamp TEXT, state TEXT, note TEXT);
      CREATE INDEX IF NOT EXISTS by_ticket ON history(ticket, state);
    """)
    return db


def playbook(rule):
    if rule == 110106:
        return "Defender | Review the detection and verify remediation immediately."
    if rule in (110104, 110105):
        return "Identity | Verify the actor and change approval with the owner."
    if rule >= 110108:
        return "Network | Compare the destination and time against the lab run."
    return "Endpoint | Match the parent process or provider to the exercise."


def ingest(db, lines, automate=False):
    new = []
    with db:
        for line in lines:
            try:
                alert = json.loads(line)
                if alert["agent"]["name"] != "MiniSOC-Win":
                    continue
                event = str(alert["id"])
                rule = int(str(alert["rule"]["id"]))
                level = int(str(alert["rule"]["level"]))
                raw = alert["timestamp"]
                fmt = "%Y-%m-%dT%H:%M:%S" + (".%f" if "." in raw else "") + "%z"
                stamp = datetime.strptime(raw, fmt)
                if rule not in TITLES or not 1 <= level <= 15 or not stamp.tzinfo:
                    continue
                if not re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", event):
                    continue
            except (KeyError, AttributeError, TypeError, ValueError):
                continue
            priority = RANK[sum(level >= n for n in (6, 10, 12))]
            cur = db.execute("""INSERT INTO cases(event,observed,rule,level,priority)
                VALUES(?,?,?,?,?) ON CONFLICT(event) DO NOTHING""",
                (event, stamp.isoformat(), rule, level, priority))
            if cur.rowcount:
                ticket = cur.lastrowid
                db.execute("INSERT INTO history VALUES(NULL,?,?, 'open','Alert imported')",
                           (ticket, now()))
                if automate:
                    db.execute("UPDATE cases SET state='investigating' WHERE id=?", (ticket,))
                    db.execute("INSERT INTO history VALUES(NULL,?,?, 'investigating',?)",
                               (ticket, now(), "Automatic triage / " + playbook(rule)))
                new.append((ticket, priority))
    return new


def transition(db, ticket, state, note, outcome=None):
    if not note.strip() or len(note) > 500:
        raise ValueError("Enter a note of 1 to 500 characters.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT state FROM cases WHERE id=?", (ticket,)).fetchone()
        if not row or state not in STATES[row["state"]]:
            raise ValueError("Unknown case or invalid transition. Check the queue.")
        if (state == "closed" and outcome not in OUTCOMES) or (state != "closed" and outcome):
            raise ValueError("Provide --outcome only when closing a case. Closure requires it.")
        db.execute("UPDATE cases SET state=?, outcome=? WHERE id=?", (state, outcome, ticket))
        db.execute("INSERT INTO history VALUES(NULL,?,?,?,?)", (ticket, now(), state, note.strip()))


def live():
    result = subprocess.run(["docker", "exec", "minisoc-wazuh.manager-1", "tail",
                             "-n", "5000", "/var/ossec/logs/alerts/alerts.json"],
                            capture_output=True, timeout=25, check=True,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return result.stdout.splitlines()


def sample():
    for i, (rule, level) in enumerate([(110108, 3), (110105, 10), (110106, 12)], 1):
        yield json.dumps(dict(id=f"0.{i}", timestamp=now(), agent=dict(name="MiniSOC-Win"),
                              rule=dict(id=rule, level=level)))


def notify(new, minimum, label="new"):
    selected = [RANK.index(p) for _, p in new if RANK.index(p) >= RANK.index(minimum)]
    if not selected:
        return
    message = f"{len(selected)} {label} case(s). Highest priority {RANK[max(selected)]}."
    print(message, flush=True)
    cmd = """
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$icon = New-Object System.Windows.Forms.NotifyIcon
try {
    $icon.Icon = [System.Drawing.SystemIcons]::Information
    $icon.Visible = $true
    $icon.ShowBalloonTip(4000,'Mini SOC','MESSAGE',[System.Windows.Forms.ToolTipIcon]::Info)
    Start-Sleep -Seconds 5
} finally { $icon.Dispose() }
"""
    try:
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference='Stop'\n" + cmd.replace("MESSAGE", message)],
                       check=True, timeout=15, capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        print("Windows notification unavailable. Cases saved locally.", file=sys.stderr)


def escalate(db):
    """Flag unresolved urgent cases once, measured from automatic triage."""
    overdue = []
    with db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute("""SELECT c.id,c.priority FROM cases c JOIN history h ON h.ticket=c.id
            WHERE h.note LIKE 'Automatic triage / %' AND c.level >= 10
            AND c.state='investigating'
            AND datetime(h.stamp) <= datetime('now', CASE WHEN c.level>=12
                THEN '-5 minutes' ELSE '-15 minutes' END)
            AND NOT EXISTS (SELECT 1 FROM history e WHERE e.ticket=c.id AND e.state='escalated')
            GROUP BY c.id""").fetchall()
        for ticket, priority in rows:
            db.execute("INSERT INTO history VALUES(NULL,?,?, 'escalated',?)",
                       (ticket, now(), "Review overdue. Contact the incident owner."))
            overdue.append((ticket, priority))
    return overdue


def atomic_write(path, content):
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
        tmp.write(content)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def health(folder):
    path = folder / "health.json"
    if not path.exists():
        return "No watcher heartbeat"
    data = json.loads(path.read_text(encoding="utf-8"))
    age = time.time() - datetime.fromisoformat(data["checked"]).timestamp()
    state = "stale" if age > 150 else data["state"]
    mode = "automatic triage" if data["automatic"] else "manual triage"
    return f"Watcher {state} / {mode} | Last check {data['checked']} | Last read {data['success'] or 'pending'}"


def watch(db, folder, demo, args):
    lock = sqlite3.connect(folder / "watcher.sqlite3", timeout=0)
    try:
        lock.execute("BEGIN EXCLUSIVE")
    except sqlite3.OperationalError:
        lock.close()
        raise ValueError("A watcher is already running or its lock is unavailable.")
    stop = folder / "stop.request"
    stop.unlink(missing_ok=True)
    last = None
    failures = 0

    def heartbeat(state):
        atomic_write(folder / "health.json", json.dumps(dict(
            state=state, checked=now(), success=last, failures=failures,
            automatic=args.auto, pid=os.getpid())))

    try:
        while not stop.exists():
            try:
                new = ingest(db, sample() if demo else live(), args.auto)
            except (OSError, subprocess.SubprocessError):
                failures += 1
                new = []
            else:
                failures = 0
                last = now()
            overdue = escalate(db) if args.auto else []
            heartbeat("retrying" if failures else "running")
            try:
                render(db, folder, demo)
            except PermissionError:
                print("Dashboard busy. Retrying next cycle.", file=sys.stderr)
            print(health(folder), flush=True)
            if args.notify:
                notify(new, args.notify)
                notify(overdue, args.notify, "overdue")
            for _ in range(60 if failures else 30):
                if stop.exists():
                    break
                time.sleep(1)
    finally:
        try:
            heartbeat("stopped")
            render(db, folder, demo)
        finally:
            lock.close()


def drill():
    """Exercise containment on a new, inert file in an isolated temporary directory."""
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        db = database(folder)
        try:
            ticket, priority = ingest(db, [list(sample())[-1]], True)[0]
            marker = folder / "exercise.txt"
            marker.write_bytes(b"Mini SOC exercise")
            if priority == "critical":
                held = marker.rename(folder / "held.txt")
                transition(db, ticket, "contained", "Moved the exercise marker.")
                held.rename(marker)
                if marker.read_bytes() != b"Mini SOC exercise":
                    raise ValueError("Restore verification failed")
                transition(db, ticket, "recovered", "Verified restored content.")
                transition(db, ticket, "closed", "Exercise finished.", "expected")
            return [r[0] for r in db.execute("SELECT state FROM history ORDER BY id")]
        finally:
            db.close()


def render(db, folder, demo):
    rows = db.execute("""SELECT * FROM cases ORDER BY state='closed',level DESC,id DESC""").fetchall()
    active = sum(r["state"] != "closed" for r in rows)
    urgent = sum(r["level"] >= 10 and r["state"] != "closed" for r in rows)
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Mini SOC | Incident queue</title><style>
body{background:#081728;color:#f1f6ff;font:16px/1.6 'Segoe UI',sans-serif;
max-width:960px;margin:5vh auto;padding:0 5%;overflow-wrap:anywhere}
b,small{color:#60ebcd;letter-spacing:.09em;text-transform:uppercase}
h1{font-size:clamp(28px,5vw,46px);margin:.3em 0}p,li{color:#bccde0}
details{background:#10273e;border-left:4px solid #60ebcd;border-radius:6px;margin:14px 0;padding:18px}
.high,.critical{border-color:#ffae79}.closed{border-color:#7891a7}
summary{cursor:pointer}strong{display:inline-block;min-width:9em}li{margin:.6em 0}
</style><main>"""
    page += f"<small>Mini SOC / {'Synthetic demo' if demo else 'Wazuh snapshot'} / {now()}</small>"
    page += f"<h1>Incident queue</h1><b>{active} active · {urgent} high or critical · {len(rows)-active} closed</b>"
    page += f"<p>{escape(health(folder))}</p>"
    page += "<p>Select a case to review its alert reference and response timeline.</p>"
    for r in rows:
        t = r["id"]
        page += f"""<details class="{r['priority']} {r['state']}"><summary>
<strong>#{t} · {r['priority'].upper()}</strong> {TITLES[r['rule']]} · {r['state']} {r['outcome'] or ''}
</summary><p>MiniSOC-Win · Rule {r['rule']} · Level {r['level']}<br>
Event {r['event']} · {r['observed']}</p><ol>"""
        for entry in db.execute("SELECT * FROM history WHERE ticket=? ORDER BY id", (t,)):
            page += f"<li>{entry['stamp']} · {entry['state']} — {escape(entry['note'])}</li>"
        page += "</ol></details>"
    path = folder / "index.html"
    atomic_write(path, page + "</main></html>")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Use separate synthetic data")
    sub = parser.add_subparsers(dest="action", required=True)
    sync = sub.add_parser("sync")
    sync.add_argument("--watch", action="store_true")
    sync.add_argument("--auto", action="store_true", help="Triage newly imported alerts")
    sub.add_parser("status")
    sub.add_parser("stop")
    sub.add_parser("drill")
    sync.add_argument("--notify", choices=RANK, help="Minimum priority for Windows alerts")
    sub.add_parser("list")
    edit = sub.add_parser("update")
    edit.add_argument("ticket", type=int)
    edit.add_argument("state", choices=list(STATES)[1:])
    edit.add_argument("--note", required=True)
    edit.add_argument("--outcome", choices=OUTCOMES)
    args = parser.parse_args()
    folder = ROOT / ("response-demo" if args.demo else "response")
    if args.action == "drill":
        print("Simulation / " + " -> ".join(drill()))
        return
    if args.action == "status":
        print(health(folder))
        return
    if args.action == "stop":
        if folder.exists():
            (folder / "stop.request").touch()
        print("Stop requested. Check status after the current pass.")
        return
    db = database(folder)
    try:
        if args.action == "sync" and args.watch:
            return watch(db, folder, args.demo, args)
        if args.action == "update":
            transition(db, args.ticket, args.state, args.note, args.outcome)
        new = []
        if args.action == "sync":
            new = ingest(db, sample() if args.demo else live(), args.auto)
            print(f"{len(new)} new case(s)", flush=True)
        if args.action == "list":
            for r in db.execute("SELECT * FROM cases ORDER BY id DESC"):
                print(r["id"], r["priority"], r["state"], r["rule"], TITLES[r["rule"]])
        print(render(db, folder, args.demo), flush=True)
        if new and args.notify:
            notify(new, args.notify)
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        sys.exit(f"Response command stopped. {exc}")
