"""Read-only case scoring and conservative loopback alert grouping."""
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

BANDS = ("low", "medium", "high", "critical")
SPAN = timedelta(minutes=10)


def band(score):
    return BANDS[min(3, score // 25)]


def evaluate(cases):
    """Annotate presentation copies. Never write to case or history records."""
    cases = list(cases)
    hosts = defaultdict(list)
    for case in cases:
        hosts[case.get("endpoint")].append(case)
    if len(hosts) > 1:
        parts = [evaluate(rows) for rows in hosts.values()]
        times = {c["id"]: datetime.fromisoformat(c["observed"]) for c in cases}
        groups = [g for part in parts for g in part["groups"]]
        groups.sort(key=lambda g: (g["score"], times[g["ids"][-1]]), reverse=True)
        return dict(groups=groups, active=sum(p["active"] for p in parts),
                    feedback=sum((p["feedback"] for p in parts), Counter()),
                    baselineDays=min(p["baselineDays"] for p in parts))
    times = {c["id"]: datetime.fromisoformat(c["observed"]).astimezone(timezone.utc)
             for c in cases}
    ordered = sorted(cases, key=lambda c: (times[c["id"]], c["id"]))
    dates = {stamp.date() for stamp in times.values()}
    counts = Counter((c["rule"], times[c["id"]].date()) for c in cases)
    recent = defaultdict(deque)
    anchors = {}
    groups = {}
    feedback = Counter(c["rule"] for c in cases if c["outcome"] == "false-positive")
    for c in ordered:
        ticket, rule = c["id"], c["rule"]
        stamp = times[ticket]
        factors = [["Wazuh level × 4", c["level"] * 4]] if rule else [["Local TCP match", 25]]
        if any(source != "Lab exercise" for source, _ in c["hits"]):
            factors.append(["Intelligence match", 30])
        if c.get("origin"):
            factors.append(["DE-01 account sequence", 35])
        previous = [stamp.date() - timedelta(days=i) for i in range(1, 8)]
        ready = rule and all(day in dates for day in previous)
        mean = sum(counts[rule, day] for day in previous) / 7 if ready else None
        queue = recent[rule]
        while queue and stamp - queue[0] > SPAN:
            queue.popleft()
        queue.append(stamp)
        if rule and len(queue) >= 5:
            factors.append(["10-minute burst", 12 if len(queue) >= 10 else 8])
        if ready and counts[rule, stamp.date()] >= max(5, 3 * mean):
            factors.append(["Above seven-day activity baseline", 10])
        if c["outcome"] == "confirmed":
            factors.append(["Confirmed outcome", 25])
        raw = sum(n for _, n in factors)
        floor = BANDS.index(c["priority"]) * 25
        if raw < floor:
            factors.append(["Existing priority minimum", floor - raw])
        score = min(100, max(raw, floor))
        c["risk"] = dict(score=score, band=band(score), factors=factors,
                         baseline=round(mean, 1) if ready else None,
                         volume=counts[rule, stamp.date()], recent=len(queue))
        if c["state"] == "closed":
            continue
        key = ticket
        if (rule == 110108 and c["priority"] == "low" and score < 25 and not c["hits"]
                and c["state"] in ("open", "investigating")):
            key = anchors.get(c["state"], ticket)
            if stamp - times[key] > SPAN:
                key = ticket
            anchors[c["state"]] = key
        if key not in groups:
            groups[key] = dict(ids=[], score=score, title=c["title"], state=c["state"])
        group = groups[key]
        group["ids"].append(ticket)
        group["score"] = max(group["score"], score)
        group["band"] = band(group["score"])
    ranked = sorted(groups.values(), key=lambda g: (g["score"], times[g["ids"][-1]]), reverse=True)
    return dict(groups=ranked, active=sum(len(g["ids"]) for g in ranked),
                feedback=feedback, baselineDays=sum(
                    datetime.now(timezone.utc).date() - timedelta(days=i) in dates for i in range(1, 8)))


def notifications(db, new):
    """Retain the first low alert in a group. Always preserve stronger signals."""
    if not new:
        return []
    cases = {row["id"]: dict(row, title="", hits=[]) for row in db.execute(
        "SELECT id,endpoint,observed,rule,level,priority,state,outcome FROM cases")}
    for ticket, source in db.execute("SELECT ticket,source FROM matches"):
        cases[ticket]["hits"].append((source, None))
    for ticket, origin in db.execute("SELECT ticket,origin FROM sequences"):
        cases[ticket]["origin"] = origin
    summary = evaluate(cases.values())
    fresh = dict(new)
    selected = []
    for group in summary["groups"]:
        # An older member in this group means its initial alert was already imported.
        if not all(ticket in fresh for ticket in group["ids"]):
            continue
        selected.append((group["ids"][0], group["band"]))
    return selected
