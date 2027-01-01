"""Shared case timeline and first-response targets. Caller supplies the signed-in actor."""
from datetime import datetime, timedelta, timezone

MINUTES = {"critical": 5, "high": 15, "medium": 60, "low": 240}


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS case_actions (
            entry INTEGER PRIMARY KEY, actor TEXT NOT NULL, assigned TEXT);
    """)


def check(db, ticket, revision):
    latest = db.execute("SELECT max(id) FROM history WHERE ticket=?", (ticket,)).fetchone()[0]
    if type(revision) is not int or latest != revision:
        raise ValueError("This case changed. Refresh the case and review its timeline.")


def summary(case, now):
    owner, raised, replied, opened = "", False, None, None
    for stamp, state, note, actor, assigned, entry in case["history"]:
        if assigned is not None:
            owner = assigned
        if state in ("escalated", "reviewed"):
            raised = state == "escalated"
        if state == "open" and not opened:
            opened = stamp
        if state in ("acknowledged", "investigating", "contained", "recovered", "closed"):
            if not replied and (actor or not note.lower().startswith(("automatic triage /", "de-01 /"))):
                replied = stamp
    minutes = MINUTES[case["priority"]]
    deadline = datetime.fromisoformat(opened) + timedelta(minutes=minutes) if opened else None
    status = "Unknown"
    if deadline:
        deadline = deadline.replace(tzinfo=deadline.tzinfo or timezone.utc)
        if replied:
            response = datetime.fromisoformat(replied)
            status = "Met" if response.replace(tzinfo=response.tzinfo or timezone.utc) <= deadline else "Late"
        else:
            status = "Overdue" if deadline <= now else "Pending"
    return dict(owner=owner, escalated=raised and case["state"] != "closed",
                revision=case["history"][-1][-1] if case["history"] else 0,
                due=deadline.isoformat() if deadline else None, sla=status, responded=replied)


def populate(db, cases):
    now = datetime.now(timezone.utc)
    for row in db.execute("""SELECT h.ticket,h.stamp,h.state,h.note,a.actor,a.assigned,h.id
            FROM history h LEFT JOIN case_actions a ON a.entry=h.id ORDER BY h.id"""):
        cases[row[0]]["history"].append(row[1:])
    for case in cases.values():
        case.update(summary(case, now))


def change(db, actor, people, body, stamp):
    ticket, action = body.get("id"), body.get("action")
    if type(ticket) is not int:
        raise ValueError("Choose a case.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM cases WHERE id=?", (ticket,)).fetchone()
        if not row or row["state"] == "closed":
            raise ValueError("Choose an active case.")
        check(db, ticket, body.get("revision"))
        case = dict(row, history=[])
        for item in db.execute("""SELECT h.stamp,h.state,h.note,a.actor,a.assigned,h.id
            FROM history h LEFT JOIN case_actions a ON a.entry=h.id WHERE ticket=? ORDER BY h.id""", (ticket,)):
            case["history"].append(tuple(item))
        current = summary(case, datetime.now(timezone.utc))
        owner = None
        if action == "assign":
            owner = body.get("owner")
            if owner not in ["", *people] or owner == current["owner"]:
                raise ValueError("Choose a different active analyst or administrator.")
            state, note = "assigned", ("Assigned to " + owner if owner else "Returned to unassigned queue")
        elif action == "acknowledge" and not current["responded"]:
            state, note = "acknowledged", "First response recorded"
        elif action == "comment" or (action == "escalate" and not current["escalated"]) or (
                action == "review" and current["escalated"]):
            state = {"comment": "comment", "escalate": "escalated", "review": "reviewed"}[action]
            note = body.get("note")
            if not isinstance(note, str) or not 1 <= len(note.strip()) <= 500:
                raise ValueError("Enter a comment or reason of 1 to 500 characters.")
            note = note.strip()
        else:
            raise ValueError("Action unavailable. Review the case timeline.")
        entry = db.execute("INSERT INTO history VALUES(NULL,?,?,?,?)", (ticket, stamp, state, note))
        db.execute("INSERT INTO case_actions VALUES(?,?,?)", (entry.lastrowid, actor, owner))
    return True
