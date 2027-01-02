"""Read-only executive summary. Current workload is independent of reporting dates."""
from collections import Counter
from datetime import datetime, timedelta
from io import BytesIO
import json


def benchmark(db, now):
    row = db.execute("""SELECT a.payload,s.available,s.checked FROM assessments a
        JOIN assessment_sync s ON s.id=1 ORDER BY a.completed DESC LIMIT 1""").fetchone()
    if not row:
        return None
    p = json.loads(row[0])["policy"]
    fresh = bool(row[1] and 0 <= (now - datetime.fromisoformat(row[2])).total_seconds() <= 1200
                 and -300 <= now.timestamp() - p["end_scan"] <= 86400)
    return dict(score=p["score"], failed=p["fail"], total=p["total_checks"],
                fresh=fresh, assessed=p["end_scan"])


def activity(rows, now, days, utc):
    start = now.date() - timedelta(days=days-1)
    counts = [Counter(), Counter()]
    for row in rows:
        for i, key in enumerate(("opened", "closed")):
            stamp = utc(row[key])
            if stamp and start <= stamp.date() and stamp <= now:
                counts[i][stamp.date()] += 1
    return [[str(day), counts[0][day], counts[1][day]]
            for day in (start + timedelta(days=i) for i in range(days))]


def summary(cases, inventory, posture, automation, detection, assessment):
    active = [c for c in cases if c["state"] != "closed"]
    devices = inventory["rows"]
    findings = [r for r in posture["rows"] if r["present"]]
    return dict(
        active=len(active), urgent=sum(c["priority"] in ("critical", "high") for c in active),
        overdue=sum(c["sla"] == "Overdue" for c in active),
        unassigned=sum(not c["owner"] for c in active),
        escalated=sum(c["escalated"] for c in active),
        priority=dict(Counter(c["priority"] for c in active)),
        approvals=sum(run["status"] == "pending" for run in automation["runs"]),
        unusual=sum(bool(detection["scores"].get(c["id"], {}).get("flagged")) for c in active),
        intelligence=sum(bool(c["hits"]) for c in active),
        assessed=sum(c["id"] in detection["scores"] for c in active),
        devices=len(devices), online=sum(d["status"] == "Active" for d in devices)
        if inventory["fresh"] else None,
        findings=len(findings) if posture["checked"] else None,
        severe=sum(r["severity"] in ("critical", "high") for r in findings) if posture["checked"] else None,
        postureFresh=posture["fresh"], benchmark=assessment)


def briefing(data, days):
    """Build a one-page, aggregate-only PDF in memory."""
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.colors import HexColor
    stream = BytesIO()
    doc = Canvas(stream, pagesize=(612, 792))
    doc.setTitle("Mini SOC | Executive briefing")
    doc.setAuthor("Mini SOC")
    ink, teal, dim, light = "#10263D", "#007D73", "#4C6477", "#EDF4F7"

    def label(x, y, value, size=11, color=ink, bold=False):
        doc.setFillColor(HexColor(color))
        doc.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        doc.drawString(x, y, str(value))

    def box(x, y, width, height, fill):
        doc.setFillColor(HexColor(fill))
        doc.rect(x, y, width, height, fill=1, stroke=0)

    s, w = data["command"], data["windows"][days]
    bench = s["benchmark"]
    demo = data["demo"]
    box(0, 684, 612, 108, ink)
    label(36, 756, "MINI SOC     /     " + ("SYNTHETIC DEMO" if demo else "LOCAL OPERATIONS"), 10, "#72EDCD", True)
    label(36, 716, "Executive briefing", 25, "#FFFFFF", True)
    label(360, 719, data["stamp"][:19].replace("T", " ") + " UTC", 10, "#FFFFFF")
    label(36, 652, "Current workload   /   all active cases", 14, ink, True)
    for i, (name, key) in enumerate([("Active", "active"), ("High or critical", "urgent"),
                                     ("Overdue", "overdue"), ("Unassigned", "unassigned")]):
        x = 36 + i * 137
        box(x, 565, 129, 68, light)
        label(x+11, 610, name, 10, dim)
        label(x+11, 579, s[key], 20, ink, True)
    series = w["activity"]
    opened, closed = (sum(r[i] for r in series) for i in (1, 2))
    label(36, 531, f"Case activity   /   {days} days", 14, ink, True)
    label(351, 531, w["start"] + "  to  " + w["end"] + " UTC", 10, dim)
    label(36, 506, f"Opened   {opened}", 11, teal, True)
    label(164, 506, f"Closed   {closed}", 11, ink, True)
    label(330, 506, f"Net change   {opened-closed:+d}", 11, dim)
    peak = max(1, max(max(r[1:]) for r in series))
    step = 540 / days
    for i, row in enumerate(series):
        for j, color in enumerate((teal, ink)):
            box(36+i*step+j*step*.43, 384, step*.38, 101*row[j+1]/peak, color)
    box(36, 383, 540, 1, dim)
    label(36, 364, "Daily counts by event date. Closures can include cases opened before the selected window.", 10, dim)
    label(36, 326, "Coverage and outstanding work", 14, ink, True)
    facts = [
        ("Watcher", "Demo" if demo else "Running" if data["status"].startswith("Watcher running") else "Check watcher"),
        ("Active endpoints / known", "Unavailable" if s["online"] is None else f'{s["online"]} / {s["devices"]}'),
        ("Reported findings", "Unavailable" if s["findings"] is None else
         f'{s["findings"]} total, {s["severe"]} high or critical' + ("" if s["postureFresh"] else " (stale)")),
        ("Local benchmark", "Unavailable" if not bench else
         f'{bench["score"]}% score, {bench["failed"]} failed' + ("" if bench["fresh"] else " (stale)")),
        ("Cases awaiting escalation review", s["escalated"]),
        ("Pending playbook approvals", s["approvals"]),
        ("Unusual active cases / scored", f'{s["unusual"]} / {s["assessed"]}' if s["assessed"] else "No scored active cases")]
    for i, (name, value) in enumerate(facts):
        y = 292 - i*29
        box(36, y-9, 540, 1, light)
        label(36, y, name, 11, dim)
        label(310, y, value, 11, ink, True)
    label(36, 64, "Private summary   /   The benchmark covers the configured local agent only.", 10, dim)
    label(36, 44, "Mini SOC    |    v3.0.0", 10, teal, True)
    doc.save()
    return stream.getvalue()
