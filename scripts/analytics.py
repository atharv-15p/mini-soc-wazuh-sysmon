"""Aggregate case analytics. Exports never include event IDs, indicators or notes."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

PRIORITIES = ("critical", "high", "medium", "low")
COLORS = ("#ff818c", "#ffb36c", "#82baff", "#60ebcd")
WINDOWS = (7, 28, 84)


def utc(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo:
            return result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        pass


def source_time(alert):
    try:
        value = alert["data"]["win"]["system"]["systemTime"]
        # Windows emits seven fractional digits. Python 3.10 accepts six.
        if isinstance(value, str) and value.endswith("Z") and "." in value:
            base, fraction = value[:-1].split(".", 1)
            if not fraction.isdigit():
                return
            value = base + "." + fraction[:6].ljust(6, "0") + "Z"
        dt = utc(value)
        return dt.isoformat() if dt else None
    except (KeyError, TypeError):
        return


def records(db):
    return db.execute("""SELECT c.priority,c.state,c.outcome,c.rule,c.observed,s.occurred,
        min(CASE WHEN h.state='open' THEN h.stamp END) AS opened,
        min(CASE WHEN h.state='acknowledged' OR h.state IN ('investigating','contained','recovered','closed')
             AND (a.actor IS NOT NULL OR (h.note NOT LIKE 'Automatic triage / %' AND h.note NOT LIKE 'DE-01 / %'))
             THEN h.stamp END) AS responded,
        min(CASE WHEN h.state='closed' THEN h.stamp END) AS closed,
        EXISTS(SELECT 1 FROM matches m WHERE m.ticket=c.id AND m.source!='Lab exercise') AS matched,
        EXISTS(SELECT 1 FROM sequences q WHERE q.ticket=c.id) AS linked
        FROM cases c JOIN history h ON c.id=h.ticket LEFT JOIN case_actions a ON a.entry=h.id LEFT JOIN event_times s ON s.ticket=c.id
        GROUP BY c.id""").fetchall()


def duration(seconds):
    if seconds is None:
        return "N/A"
    if seconds < 60:
        return f"{seconds:.2f}s"
    if seconds < 3600:
        return f"{seconds/60:.1f}m"
    return f"{seconds/3600:.1f}h"


def summarize(rows, end, days):
    start = end.date() - timedelta(days=days-1)
    daily = [0] * days
    severity, outcomes, rules = Counter(), Counter(), Counter()
    delays = {"MTTD": [], "MTTR": [], "Closure": []}
    matched = linked = 0
    for row in rows:
        opened = utc(row["opened"])
        if not opened or opened.date() < start or opened > end:
            continue
        daily[(opened.date() - start).days] += 1
        severity[row["priority"]] += 1
        outcomes[row["outcome"] or "active"] += 1
        rules[int(row["rule"])] += 1
        matched += row["matched"]
        linked += row["linked"]
        for label, left, right in (("MTTD", utc(row["occurred"]), utc(row["observed"])),
                                   ("MTTR", opened, utc(row["responded"])),
                                   ("Closure", opened, utc(row["closed"]))):
            if left and right and left <= right <= end:
                delays[label].append((right-left).total_seconds())
    means = {k: (duration(sum(v)/len(v) if v else None), len(v)) for k,v in delays.items()}
    return dict(days=days, start=start, end=end, daily=daily, total=sum(daily), severity=severity,
                outcomes=outcomes, rules=rules, means=means, matched=matched, linked=linked)


def buckets(stats, step):
    return [((stats["start"] + timedelta(days=i)).strftime("%d %b"),
             sum(stats["daily"][i:i+step])) for i in range(0, stats["days"], step)]


def metrics(stats):
    total = stats["total"]
    active = stats["outcomes"]["active"]
    return [("Cases opened", str(total), f"{active} still active"),
            ("Closed", str(total-active), f"{stats['outcomes']['confirmed']} confirmed")] + [
        (label, value, f"{count} timed cases") for label,(value,count) in stats["means"].items()]


def chart(stats, step):
    series = buckets(stats, step)
    peak = max(1, max(v for _,v in series))
    bars = ""
    for i, (label, value) in enumerate(series):
        show = i % max(1, len(series)//6) == 0
        bars += (f'<div tabindex="0" aria-label="{label}, {value} cases" data-tip="{label} / {value}">'
                 f'<i style="height:{max(1, 100*value/peak):.2f}%;opacity:{1 if value else .18}"></i>'
                 f'<small>{label if show else ""}</small></div>')
    return f'<div class="bars">{bars}</div>'


def panel(s):
    cards = "".join(f"<article>{k}<strong>{v}</strong>{note}</article>" for k,v,note in metrics(s))
    dist = ""
    for priority, color in zip(PRIORITIES,COLORS):
        n = s["severity"][priority]
        dist += (f'<div class="row">{priority.title()}<span><i style="background:{color};'
                 f'width:{100*n/max(1,s["total"])}%"></i></span><b>{n}</b></div>')
    outcomes = "".join(f'<div class="pair">{k.title()}<b>{s["outcomes"][k]}</b></div>'
                       for k in ("active","expected","false-positive","confirmed"))
    rules = "".join(f'<div class="pair">{("Rule "+str(k)) if k else "TCP snapshot"}<b>{v}</b></div>'
                    for k,v in s["rules"].most_common(5))
    return f"""<section id="p{s['days']}"><p>{s['start']} through {s['end'].date()} · UTC</p>
<div class="cards">{cards}</div>
<div class="grid"><article><h2>Case volume</h2>
<input type="radio" name="bin{s['days']}" id="d{s['days']}" checked><label for="d{s['days']}">Daily</label>
<input class="week" type="radio" name="bin{s['days']}" id="w{s['days']}"><label for="w{s['days']}">7-day groups</label>
<div class="daily">{chart(s,1)}</div><div class="weekly">{chart(s,7)}</div></article>
<article><h2>Priority</h2>{dist}</article>
<article><h2>Top sources</h2>{rules or "No cases in this window"}</article>
<article><h2>Outcomes</h2>{outcomes}<p>{s['matched']} intelligence matches · {s['linked']} DE-01 cases</p></article></div></section>"""


def html(summaries, demo):
    template = Path(__file__).with_name("analytics.html").read_text(encoding="utf-8")
    return (template.replace("@MODE@", "Synthetic demo" if demo else "Local cases")
            .replace("@STAMP@", summaries[0]["end"].strftime("%Y-%m-%d %H:%M UTC"))
            .replace("@PANELS@", "".join(panel(s) for s in summaries)))


def pdf(s, demo, path):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.colors import HexColor
    with NamedTemporaryFile(dir=path.parent, suffix=".pdf", delete=False) as f:
        tmp = Path(f.name)
    try:
        c = Canvas(str(tmp), pagesize=(612,792))
        c.setTitle("Mini SOC | 28-day operations report")
        c.setAuthor("Mini SOC")
        def rect(x,y,w,h,color):
            c.setFillColor(HexColor(color))
            c.rect(x,y,w,h,stroke=0,fill=1)
        def text(x,y,value,size=10,color="#c2d5e8",bold=False):
            c.setFillColor(HexColor(color))
            c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
            c.drawString(x,y,str(value))
        navy, mint, white = "#10273e", "#60ebcd", "#f1f6ff"
        rect(0,0,612,792,"#081728")
        text(36,748,"MINI SOC    /    " + ("SYNTHETIC DEMO" if demo else "LOCAL CASES"),11,mint,True)
        text(36,705,"Operations report",30,white,True)
        text(36,680,f"28 days from {s['start']} through {s['end']:%Y-%m-%d %H:%M} UTC")
        for i,(label,value,note) in enumerate(metrics(s)):
            x = 36+i*109
            rect(x,572,103,84,navy)
            text(x+9,636,label)
            text(x+9,609,value,17,white,True)
            text(x+9,586,note,8)
        text(36,536,"Daily case volume",15,white,True)
        for i,(label,n) in enumerate(buckets(s,1)):
            x=36+i*19.3
            height=95*n/max(1,max(s["daily"]))
            rect(x,391,14,max(1,height),mint if n else navy)
            if n:
                text(x,396+height,n,8)
            if i%7==0:
                text(x,375,label,9)
        for i,(heading,values) in enumerate([
                ("Priority",[(k,s["severity"][k]) for k in PRIORITIES]),
                ("Outcomes",[(k,s["outcomes"][k]) for k in ("active","expected","false-positive","confirmed")]),
                ("7-day groups",buckets(s,7))]):
            x=36+i*182
            rect(x,189,175,149,navy)
            text(x+12,312,heading,13,white,True)
            for j,(key,n) in enumerate(values):
                text(x+12,284-23*j,key.title())
                text(x+126,284-23*j,n,10,mint,True)
        text(36,160,f"{s['matched']} intelligence matches     /     {s['linked']} DE-01 cases",11,mint,True)
        text(36,125,"MTTD measures Windows event to Wazuh alert. MTTR measures case opening to first manual action.")
        text(36,107,"Closure measures opening to close. Means exclude missing or reversed times. Today is partial.")
        text(36,89,"Includes exercises. Outcomes and priorities reflect the latest state of cases opened in this period.")
        text(36,42,"MINI SOC    /    SECURITY OPERATIONS",9,mint,True)
        text(537,42,"1 / 1")
        c.save()
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)


def generate(db, folder, demo, write, force=False):
    end = datetime.now(timezone.utc)
    rows = records(db)
    summaries = [summarize(rows,end,n) for n in WINDOWS]
    write(folder/"analytics.html",html(summaries,demo))
    target = folder / f"report-{end.date()}.pdf"
    if force or not target.exists():
        pdf(summaries[1],demo,target)
    return target
