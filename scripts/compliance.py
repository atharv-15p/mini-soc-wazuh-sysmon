"""Read completed local lab assessments. Never execute policy rules or remediation text."""
from collections import Counter
from datetime import datetime, timezone
import json
import subprocess

if __package__:
    from . import fleet
else:
    import fleet

# This helper runs inside the pinned manager, reading only its local agent report.
READER = """
import json, sqlite3
db = sqlite3.connect('file:/var/ossec/queue/db/001.db?mode=ro', uri=True, timeout=2)
db.row_factory = sqlite3.Row
db.execute('PRAGMA query_only=ON')
db.execute('BEGIN')
policy = db.execute('''SELECT p.name,p.id,p.hash_file,s.end_scan,s.pass,s.fail,s.invalid,
                       s.total_checks,s.score FROM sca_policy p JOIN sca_scan_info s
                       ON p.id=s.policy_id WHERE p.id='cis_win11_enterprise'
                       ORDER BY s.end_scan DESC LIMIT 1''').fetchone()
if policy:
    rows = [dict(r) for r in db.execute('''SELECT id,title,result,remediation FROM sca_check
            WHERE policy_id=? ORDER BY id''', (policy['id'],))]
    tags = {}
    for key, standard, value in db.execute('SELECT id_check,key,value FROM sca_check_compliance'):
        tags.setdefault(key, []).append([standard,value])
    for row in rows:
        row['tags'] = tags.get(row['id'], [])
    print(json.dumps(dict(policy=dict(policy), rows=rows)))
else:
    print('null')
"""


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS assessments(
            id INTEGER PRIMARY KEY, completed INTEGER UNIQUE, payload TEXT);
        CREATE TABLE IF NOT EXISTS assessment_sync(
            id INTEGER PRIMARY KEY, checked TEXT, available INTEGER);
    """)


def read(db):
    if not any(row["endpoint"] == fleet.LOCAL and row["status"] == "Active"
               for row in fleet.snapshot(db)["rows"]):
        raise ValueError("Local agent not active")
    result = subprocess.run(["docker", "exec", "-i", "minisoc-wazuh.manager-1",
                             "/var/ossec/framework/python/bin/python3", "-"],
                            input=READER.encode(), capture_output=True, check=True, timeout=12,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return json.loads(result.stdout)


def save(db, report, stamp):
    policy, rows = report["policy"], report["rows"]
    completed = policy["end_scan"]
    if not 0 < completed <= datetime.fromisoformat(stamp).timestamp() + 300:
        raise ValueError("Invalid assessment time")
    counts = Counter(row["result"] for row in rows)
    expected = Counter({"passed": policy["pass"], "failed": policy["fail"],
                        "not applicable": policy["invalid"]})
    if (not rows or counts != expected or len(rows) != policy["total_checks"]
            or len({r["id"] for r in rows}) != len(rows) or not 0 <= policy["score"] <= 100):
        raise ValueError("Incomplete assessment")
    for row in rows:
        if not isinstance(row["title"], str) or type(row["id"]) is not int:
            raise ValueError("Invalid check")
        row["remediation"] = row.get("remediation") or ""
        row["tags"] = sorted([str(k), str(v)] for k, v in row.get("tags", []))
    with db:
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT max(completed) FROM assessments").fetchone()[0]
        if previous and previous > completed:
            raise ValueError("Older assessment")
        db.execute("INSERT OR IGNORE INTO assessments(completed,payload) VALUES(?,?)",
                   (completed, json.dumps(report)))
        db.execute("DELETE FROM assessments WHERE id NOT IN (SELECT id FROM assessments ORDER BY completed DESC LIMIT 30)")
        db.execute("INSERT OR REPLACE INTO assessment_sync VALUES(1,?,1)", (stamp,))


def refresh(db, stamp, demo):
    try:
        if demo:
            if not db.execute("SELECT 1 FROM assessments").fetchone():
                save(db, example(int(datetime.fromisoformat(stamp).timestamp()) - 43200, False), stamp)
            report = example(int(datetime.fromisoformat(stamp).timestamp()), True)
        else:
            report = read(db)
        save(db, report, stamp)
        return "Compliance " + str(len(report["rows"])) + " checks"
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError, KeyError):
        with db:
            db.execute("UPDATE assessment_sync SET available=0")
        return "Compliance unavailable"


def snapshot(db):
    sync = db.execute("SELECT * FROM assessment_sync").fetchone()
    history = []
    latest = None
    for record in db.execute("""SELECT CASE WHEN id IN
            (SELECT id FROM assessments ORDER BY completed DESC LIMIT 2)
            THEN payload ELSE json_object('policy',json_extract(payload,'$.policy')) END
            FROM assessments ORDER BY completed DESC"""):
        report = json.loads(record[0])
        p = report["policy"]
        history.append(dict(completed=p["end_scan"], score=p["score"], name=p["name"],
                            passed=p["pass"], failed=p["fail"], excluded=p["invalid"]))
        if latest is None:
            latest = report
        elif len(history) == 2:
            current = latest["policy"]
            if all(p.get(k) == current.get(k) for k in ("id", "name", "hash_file")):
                latest["previous"] = p["end_scan"]
                old = {r["id"]: r for r in report["rows"]}
                for row in latest["rows"]:
                    earlier = old.pop(row["id"], None)
                    if earlier and earlier["title"] == row["title"]:
                        row["before"] = earlier["result"]
                latest["removed"] = len(old)
    if not latest:
        return None
    now = datetime.now(timezone.utc)
    latest.update(history=history, endpoint=fleet.LOCAL, checked=sync["checked"],
                  fresh=bool(sync["available"] and
                             0 <= (now - datetime.fromisoformat(sync["checked"])).total_seconds() <= 1200
                             and -300 <= now.timestamp() - history[0]["completed"] <= 86400))
    latest["policy"].pop("hash_file", None)
    return latest


def example(end, updated):
    rows = []
    for i, title in enumerate(["Review audit log retention", "Review screen lock policy",
                               "Review update settings", "Review backup policy", "Review optional services"]):
        states = ["passed", "failed", "failed", "passed", "not applicable"]
        if not updated:
            states[0], states[1] = "failed", "passed"
        rows.append(dict(id=100+i, title=title, result=states[i],
                         remediation="Review the approved baseline with the system owner.",
                         tags=[["training", str(i+1)]]))
    policy = dict(name="Training baseline · synthetic", id="demo", end_scan=end,
                  score=50, fail=2, invalid=1, total_checks=5)
    policy["pass"] = 2
    return dict(policy=policy, rows=rows)
