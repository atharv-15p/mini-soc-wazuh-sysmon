"""Read existing Wazuh state reports and keep remediation decisions local."""
from collections import Counter
from datetime import datetime, timezone
import json
import re
import subprocess

if __package__:
    from . import fleet
else:
    import fleet

STAGES = ("Open", "Reviewing", "Planned", "Awaiting verification", "Exception")
FIELDS = {
    "inventory-packages": "agent.id,agent.name",
    "vulnerabilities": ("agent.id,agent.name,package.name,package.version,package.architecture,"
                        "vulnerability.id,vulnerability.severity,vulnerability.score.base,"
                        "vulnerability.score.version,vulnerability.under_evaluation"),
}


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS posture_sync (
            id INTEGER PRIMARY KEY, checked TEXT, available INTEGER, packages TEXT);
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY, endpoint TEXT, cve TEXT, package TEXT, version TEXT,
            arch TEXT, severity TEXT, score REAL, scale TEXT, pending INTEGER,
            first_seen TEXT, last_seen TEXT, present INTEGER DEFAULT 1,
            stage TEXT DEFAULT 'Open', revision INTEGER DEFAULT 0,
            UNIQUE(endpoint,cve,package,version,arch));
        CREATE TABLE IF NOT EXISTS remediation (
            id INTEGER PRIMARY KEY, finding INTEGER, stamp TEXT, actor TEXT, stage TEXT, note TEXT);
    """)


def report(index):
    # Fixed read-only request. Credentials stay in the manager container.
    url = ("https://wazuh.indexer:9200/wazuh-states-" + index +
           "-*/_search?size=5000&track_total_hits=true&_source=" + FIELDS[index])
    command = r"""set -eu
auth=$(printf '%s:%s' "$INDEXER_USERNAME" "$INDEXER_PASSWORD" | base64 -w0)
printf 'header = "Authorization: Basic %s"\n' "$auth" |
curl -q -fsS --config - --cacert /etc/ssl/root-ca.pem --cert /etc/ssl/filebeat.pem \
 --key /etc/ssl/filebeat.key --max-time 7 '""" + url + "'"
    result = subprocess.run(["docker", "exec", "-i", "minisoc-wazuh.manager-1", "sh"],
                            input=command.encode(), capture_output=True, check=True, timeout=10,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return complete(json.loads(result.stdout))


def complete(result):
    shards, hits = result["_shards"], result["hits"]
    if (result["timed_out"] or not shards["total"] or shards["failed"]
            or shards["successful"] != shards["total"] or hits["total"]["relation"] != "eq"
            or hits["total"]["value"] != len(hits["hits"])):
        raise ValueError("Incomplete index report")
    return [row["_source"] for row in hits["hits"]]


def clean(value, size=256):
    if not isinstance(value, str) or len(value) > size or not value.isprintable():
        raise ValueError("Unexpected report field")
    return value.strip()


def normalize(item):
    host = fleet.identify(item["agent"])
    v, p = item["vulnerability"], item["package"]
    cve, package = v["id"], clean(p["name"])
    if not package or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,12}", cve):
        raise ValueError("Unexpected identifier")
    severity = clean(v.get("severity", "unknown")).lower()
    if severity not in ("critical", "high", "medium", "low"):
        severity = "unknown"
    score = v.get("score") or {}
    base = score.get("base")
    if base == -1 and score.get("version") == "-":
        base = None
        score = {}
    if base is not None and (type(base) not in (int, float) or not 0 <= base <= 10):
        raise ValueError("Unexpected score")
    return (host, cve, package, clean(p.get("version", "")), clean(p.get("architecture", "")),
            severity, base, clean(score.get("version", ""), 16), bool(v.get("under_evaluation")))


def save(db, packages, reports, stamp):
    counts = Counter(fleet.identify(row["agent"]) for row in packages)
    items = [normalize(row) for row in reports]
    with db:
        db.execute("BEGIN IMMEDIATE")
        previous = {r[0] for r in db.execute("SELECT id FROM findings WHERE present=1")}
        db.execute("UPDATE findings SET present=0")
        for item in items:
            db.execute("""INSERT INTO findings(endpoint,cve,package,version,arch,severity,score,
                scale,pending,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(endpoint,cve,package,version,arch) DO UPDATE SET
                severity=excluded.severity,score=excluded.score,scale=excluded.scale,
                pending=excluded.pending,last_seen=excluded.last_seen,present=1""", (*item, stamp, stamp))
        current = {r[0] for r in db.execute("SELECT id FROM findings WHERE present=1")}
        for key in previous ^ current:
            db.execute("""UPDATE findings SET revision=revision+1,
                       stage=CASE WHEN present=1 THEN 'Open' ELSE stage END WHERE id=?""", (key,))
            db.execute("INSERT INTO remediation VALUES(NULL,?,?,NULL,?,'')",
                       (key, stamp, "Reported" if key in current else "No longer reported"))
        db.execute("INSERT OR REPLACE INTO posture_sync VALUES(1,?,1,?)", (stamp, json.dumps(counts)))
    return len(current)


def refresh(db, stamp):
    try:
        count = save(db, report("inventory-packages"), report("vulnerabilities"), stamp)
        return f"Posture {count} reported"
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        with db:
            db.execute("UPDATE posture_sync SET available=0")
        return "Posture unavailable"


def snapshot(db):
    sync = db.execute("SELECT * FROM posture_sync WHERE id=1").fetchone()
    rows = {r["id"]: dict(r, history=[]) for r in db.execute(
        "SELECT * FROM findings ORDER BY present DESC,score DESC,cve,endpoint")}
    for event in db.execute("SELECT finding,stamp,actor,stage,note FROM remediation ORDER BY id DESC"):
        rows[event[0]]["history"].append(event[1:])
    checked = sync["checked"] if sync else None
    fresh = bool(sync and sync["available"] and 0 <= (datetime.now(timezone.utc) -
                 datetime.fromisoformat(checked)).total_seconds() <= 1200)
    return dict(checked=checked, fresh=fresh, packages=json.loads(sync["packages"]) if sync else {},
                rows=list(rows.values()), stages=STAGES)


def change(db, actor, body, stamp):
    key, revision = body.get("id"), body.get("revision")
    stage, note = body.get("stage"), body.get("note")
    if (type(key) is not int or type(revision) is not int or stage not in STAGES
            or not isinstance(note, str) or not 1 <= len(note.strip()) <= 500):
        raise ValueError("Choose a stage and enter a note of 1 to 500 characters.")
    with db:
        updated = db.execute("""UPDATE findings SET stage=?,revision=revision+1
            WHERE id=? AND revision=? AND present=1""", (stage, key, revision))
        if not updated.rowcount:
            raise ValueError("Finding changed or unavailable. Refresh before updating.")
        db.execute("INSERT INTO remediation VALUES(NULL,?,?,?,?,?)", (key, stamp, actor, stage, note.strip()))
    return True


def demo(db, stamp):
    agent = dict(id="001", name="MiniSOC-Win")
    rows = []
    for i, (name, severity, score) in enumerate([
            ("Sample editor", "High", 7.8), ("Example reader", "Medium", 5.5),
            ("Training utility", "Low", 2.1)], 1):
        rows.append(dict(agent=agent, package=dict(name=name, version="1.0", architecture="x64"),
                         vulnerability=dict(id=f"CVE-0000-{i:04}", severity=severity,
                                            score=dict(base=score, version="3.1"))))
    save(db, rows, rows, stamp)
    return "Posture synthetic"
