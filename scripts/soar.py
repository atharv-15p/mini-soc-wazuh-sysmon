"""Fixed local playbooks. No executable actions or paths are accepted from alerts."""
import json
from time import perf_counter

BOOKS = {
    "PB-01": ("Endpoint validation", "Check the process or provider against the lab schedule."),
    "PB-02": ("Network review", "Verify the destination and time against the expected lab activity."),
    "PB-03": ("Identity review", "Verify the actor and provisioning approval with the account owner."),
    "PB-04": ("Defender review", "Check the detection and remediation history in Windows Security."),
    "PB-05": ("Indicator review", "Confirm the indicator source, age and independent evidence."),
    "PB-06": ("Privilege correlation", "Check both linked cases and verify the administrator grant."),
}


def select(rule, matched, origin):
    if origin:
        return "PB-06"
    if rule == 110106:
        return "PB-04"
    if matched or rule == 0:
        return "PB-05"
    if rule in (110104, 110105):
        return "PB-03"
    return "PB-02" if rule >= 110108 else "PB-01"


def log(db, run, stamp, label):
    db.execute("INSERT INTO run_steps(run,stamp,label) VALUES(?,?,?)", (run, stamp, label))


def start(db, ticket, stamp, mapping, manual=False):
    """Run in the caller's transaction so an imported case cannot lose its trigger."""
    began = perf_counter()
    row = db.execute("""SELECT c.*, s.origin, t.occurred FROM cases c
        LEFT JOIN sequences s ON c.id=s.ticket LEFT JOIN event_times t ON c.id=t.ticket
        WHERE c.id=?""", (ticket,)).fetchone()
    if not row or row["state"] not in ("open", "investigating"):
        raise ValueError("Choose an open case or an investigation.")
    sources = [r[0] for r in db.execute(
        "SELECT DISTINCT source FROM matches WHERE ticket=? ORDER BY source", (ticket,))]
    book = select(row["rule"], any(s != "Lab exercise" for s in sources), row["origin"])
    evidence = {key: row[key] for key in ("id", "observed", "rule", "level", "priority",
                                           "state", "origin", "occurred")}
    evidence.update(technique=mapping.get(row["rule"]), sources=sources,
                    alert=row["event"] if row["rule"] else None)
    evidence["previous_hour"] = db.execute("""SELECT count(*) FROM cases
        WHERE endpoint=? AND rule=? AND id!=? AND julianday(observed) BETWEEN
        julianday(?,'-1 hour') AND julianday(?)""",
        (row["endpoint"], row["rule"], ticket, row["observed"], row["observed"])).fetchone()[0]
    state = "pending" if row["priority"] in ("high", "critical") else "completed"
    cur = db.execute("""INSERT INTO runs(ticket,book,trigger,started,status,evidence,elapsed)
        VALUES(?,?,?,?,?,?,0) ON CONFLICT(ticket,book) DO NOTHING""",
        (ticket, book, "manual" if manual else "automatic", stamp, state, json.dumps(evidence)))
    if not cur.rowcount:
        if manual:
            raise ValueError("This playbook already ran for that case.")
        return
    run = cur.lastrowid
    cancel(db, ticket, stamp, "Replaced by a correlated playbook", run)
    log(db, run, stamp, "Captured case metadata and indicator source names")
    log(db, run, stamp, f"Related cases in the preceding hour: {evidence['previous_hour']}")
    log(db, run, stamp, BOOKS[book][1])
    log(db, run, stamp, "Awaiting simulation approval" if state == "pending" else "Evidence review prepared")
    db.execute("UPDATE runs SET elapsed=? WHERE id=?", ((perf_counter()-began)*1000, run))
    return run


def cancel(db, ticket, stamp, reason, exclude=0):
    for (run,) in db.execute("""SELECT id FROM runs WHERE ticket=? AND id!=?
                               AND status IN ('pending','failed')""", (ticket, exclude)).fetchall():
        db.execute("UPDATE runs SET status='cancelled' WHERE id=?", (run,))
        log(db, run, stamp, reason)


def action(db, request, ir):
    kind, number = request.get("action"), request.get("id")
    if type(number) is not int or not 0 < number < 2**63:
        raise ValueError("Invalid case or run number.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        if kind == "start":
            return start(db, number, ir.now(), ir.techniques.MAPPING, True)
        row = db.execute("""SELECT r.status,c.state FROM runs r JOIN cases c ON c.id=r.ticket
                            WHERE r.id=?""", (number,)).fetchone()
        if not row or row["status"] not in ("pending","failed") or row["state"] not in ("open","investigating"):
            raise ValueError("This run is no longer awaiting a decision. Refresh the queue.")
        if kind == "decline":
            state = "declined"
            log(db, number, ir.now(), "Analyst declined the exercise")
        elif kind == "approve":
            log(db, number, ir.now(), "Analyst approved the isolated marker exercise")
            try:
                steps = ir.drill()
                if steps != ["open", "investigating", "contained", "recovered", "closed"]:
                    raise RuntimeError("Unexpected exercise sequence")
            except Exception as error:
                state = "failed"
                log(db, number, ir.now(), "Exercise failed. " + type(error).__name__)
            else:
                state = "completed"
                log(db, number, ir.now(), "Simulation only. Moved the temporary marker")
                log(db, number, ir.now(), "Restored and verified the marker in an isolated exercise")
        else:
            raise ValueError("Unknown playbook action.")
        db.execute("UPDATE runs SET status=? WHERE id=?", (state, number))
    return number


def snapshot(db):
    runs = {}
    for row in db.execute("SELECT * FROM runs ORDER BY id DESC"):
        item = dict(row)
        item["evidence"] = json.loads(item["evidence"])
        item["steps"] = []
        runs[row["id"]] = item
    for row in db.execute("SELECT run,stamp,label FROM run_steps ORDER BY id"):
        runs[row[0]]["steps"].append(row[1:])
    return {"books": BOOKS, "runs": list(runs.values())}
