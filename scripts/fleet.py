"""Local inventory from the same Wazuh manager as the alert stream."""
from datetime import datetime, timezone
import re
import subprocess

LOCAL = "001:MiniSOC-Win"


def identify(agent):
    name = agent["name"]
    number = agent.get("id", "001" if name == "MiniSOC-Win" else "")
    if not (re.fullmatch(r"[0-9]{3,10}", number) and int(number)
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)):
        raise ValueError("Invalid agent")
    return number + ":" + name


def event_key(agent, event):
    endpoint = identify(agent)
    return event if endpoint == LOCAL else endpoint + "/" + event


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS endpoints (
            endpoint TEXT PRIMARY KEY, status TEXT, team TEXT DEFAULT '', importance TEXT DEFAULT 'Standard');
        CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY, checked TEXT);
    """)
    with db:
        if "endpoint" not in {r[1] for r in db.execute("PRAGMA table_info(cases)")}:
            db.execute("BEGIN IMMEDIATE")
            if "endpoint" not in {r[1] for r in db.execute("PRAGMA table_info(cases)")}:
                db.execute("ALTER TABLE cases ADD COLUMN endpoint TEXT NOT NULL DEFAULT '001:MiniSOC-Win'")
                db.execute("CREATE INDEX cases_by_endpoint ON cases(endpoint,rule,observed)")
                db.execute("INSERT OR IGNORE INTO endpoints(endpoint) SELECT DISTINCT endpoint FROM cases")
    db.execute("""CREATE TRIGGER IF NOT EXISTS track_endpoint AFTER INSERT ON cases
                  BEGIN INSERT OR IGNORE INTO endpoints(endpoint) VALUES(new.endpoint); END""")


def parse(output):
    agents = {}
    manager = False
    for line in output.splitlines():
        if not line.strip().startswith("ID:"):
            continue
        match = re.fullmatch(r"ID: ([0-9]+), Name: ([^,]+), IP: [^,]+, (.+)", line.strip())
        if not match:
            raise ValueError("Unexpected agent record")
        number, name, status = match.groups()
        if number == "000":
            manager = True
            continue
        key = identify(dict(id=number, name=name))
        agents[key] = status if status in {"Active", "Disconnected", "Never connected", "Pending"} else "Unknown"
    if not manager:
        raise ValueError("Missing manager")
    return agents


def refresh(db):
    try:
        result = subprocess.run(["docker", "exec", "minisoc-wazuh.manager-1",
                                 "/var/ossec/bin/agent_control", "-l"],
                                capture_output=True, timeout=10, check=True,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        agents = parse(result.stdout.decode())
    except (OSError, ValueError, subprocess.SubprocessError):
        with db:
            db.execute("INSERT OR REPLACE INTO inventory VALUES(1,NULL)")
        return "Inventory unavailable"
    with db:
        db.execute("UPDATE endpoints SET status=NULL")
        db.executemany("""INSERT INTO endpoints(endpoint,status) VALUES(?,?)
            ON CONFLICT(endpoint) DO UPDATE SET status=excluded.status""", agents.items())
        db.execute("INSERT OR REPLACE INTO inventory VALUES(1,?)",
                   (datetime.now(timezone.utc).isoformat(timespec="seconds"),))
    return f"{sum(s == 'Active' for s in agents.values())}/{len(agents)} agents active"


def snapshot(db):
    check = db.execute("SELECT checked FROM inventory WHERE id=1").fetchone()
    checked = check[0] if check else None
    fresh = bool(checked and 0 <= (datetime.now(timezone.utc) -
                                   datetime.fromisoformat(checked)).total_seconds() <= 120)
    rows = [dict(r) for r in db.execute("""SELECT * FROM endpoints ORDER BY endpoint""")]
    for row in rows:
        row["status"] = (row["status"] or "Not listed") if fresh else "Unknown"
    return dict(checked=checked, fresh=fresh, rows=rows)


def manage(db, body):
    team, importance, key = body["team"].strip(), body["importance"], body["endpoint"]
    if (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_. -]{0,40}", team)
            or importance not in ("Standard", "Important", "Critical")):
        raise ValueError("Invalid endpoint settings")
    with db:
        if not db.execute("UPDATE endpoints SET team=?,importance=? WHERE endpoint=?",
                          (team, importance, key)).rowcount:
            raise ValueError("Unknown endpoint")
    return True
