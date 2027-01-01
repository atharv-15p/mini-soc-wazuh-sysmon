"""Local five-nearest-neighbor novelty detection on minimal case metadata."""
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from heapq import nsmallest
import json
import math
import random

K = 5
MIN_CASES = 50
MIN_DAYS = 7
MAX_REFERENCE = 256
LABELS = ("Rule ID", "Alert level", "Time of day", "Same-rule burst", "Total volume")


def features(events):
    """Use earlier observations only, breaking timestamp ties by case number."""
    recent = deque()
    frequencies = Counter()
    for stamp, ticket, rule, level in sorted(events):
        while recent and stamp - recent[0][0] > timedelta(minutes=10):
            frequencies[recent.popleft()[1]] -= 1
        phase = 2 * math.pi * (stamp.hour * 60 + stamp.minute) / 1440
        vector = (rule, level/15, math.sin(phase), math.cos(phase),
                  math.log1p(frequencies[rule])/3, math.log1p(len(recent))/3)
        yield stamp, ticket, vector
        recent.append((stamp, rule))
        frequencies[rule] += 1


def parts(a, b):
    return (0.5 * (a[0] != b[0]), (a[1]-b[1])**2,
            ((a[2]-b[2])**2 + (a[3]-b[3])**2)/8,
            (a[4]-b[4])**2, (a[5]-b[5])**2)


def neighbors(vector, training, exclude=None):
    candidates = ((math.sqrt(sum(diff)), i, diff) for i, other in enumerate(training)
                  if i != exclude for diff in [parts(vector, other)])
    nearest = nsmallest(K, candidates)
    distance = sum(row[0] for row in nearest) / K
    contributions = [sum(row[2][i] for row in nearest)/K for i in range(len(LABELS))]
    return distance, contributions


@lru_cache(maxsize=4)
def cutoff(training):
    distances = sorted(neighbors(v, training, i)[0] for i, v in enumerate(training))
    return max(0.10, distances[math.ceil(.95*len(distances))-1])


def baseline(vectors, day):
    start = day - timedelta(days=30)
    prior = [(stamp.date(), vector) for stamp, _, vector in vectors if start <= stamp.date() < day]
    dates = len({d for d, _ in prior})
    # Spread the bounded reference across the full time range, even after a burst.
    if len(prior) > MAX_REFERENCE:
        prior = [prior[round(i*(len(prior)-1)/(MAX_REFERENCE-1))] for i in range(MAX_REFERENCE)]
    training = tuple(v for _, v in prior)
    ready = dates >= MIN_DAYS and len(training) >= MIN_CASES
    info = dict(count=len(training), days=dates, needed=MIN_CASES, neededDays=MIN_DAYS,
                ready=ready, day=str(day), threshold=round(cutoff(training), 5) if ready else None)
    return training if ready else (), info


def score(vector, training):
    distance, contributions = neighbors(vector, training)
    threshold = cutoff(training)
    factors = sorted(zip(LABELS, contributions), key=lambda p: -p[1])
    return dict(distance=round(distance, 5), threshold=round(threshold, 5),
                flagged=distance > threshold,
                reasons=[name for name, weight in factors if weight > 1e-8][:2])


def refresh(db, now):
    local = "001:MiniSOC-Win"
    keys = {local} | {r[0] for r in db.execute("SELECT DISTINCT endpoint FROM cases")}
    models = {key: refresh_endpoint(db, now, key) for key in sorted(keys)}
    info = dict(models[local], endpoints=models)
    with db:
        db.execute("INSERT OR REPLACE INTO anomaly_status VALUES(1,?)", (json.dumps(info),))
    return info


def refresh_endpoint(db, now, endpoint):
    day = now.date()
    # Include a ten-minute lead-in for the earliest training samples.
    since = day - timedelta(days=31)
    events = []
    for row in db.execute("""SELECT observed,id,rule,level FROM cases
                            WHERE endpoint=? AND date(observed)>=?""", (endpoint, str(since))):
        stamp = datetime.fromisoformat(row[0]).astimezone(timezone.utc)
        if stamp <= now:
            events.append((stamp, *row[1:]))
    vectors = list(features(events))
    training, info = baseline(vectors, day)
    with db:
        if training:
            seen = {row[0] for row in db.execute("SELECT ticket FROM anomaly_scores WHERE day=?", (str(day),))}
            for stamp, ticket, vector in vectors:
                if stamp.date() == day and ticket not in seen:
                    result = score(vector, training)
                    result.update(reference=info["count"], scored=now.isoformat(timespec="seconds"))
                    db.execute("INSERT OR IGNORE INTO anomaly_scores VALUES(?,?,?)",
                               (ticket, str(day), json.dumps(result)))
        info["checked"] = now.isoformat(timespec="seconds")
    return info


def snapshot(db):
    row = db.execute("SELECT info FROM anomaly_status WHERE id=1").fetchone()
    return dict(model=json.loads(row[0]) if row else None,
                scores={r[0]: json.loads(r[1]) for r in db.execute("SELECT ticket,result FROM anomaly_scores")})


@lru_cache(maxsize=1)
def exercise():
    """Deterministic, isolated reference and held-out cases. Never write to the live DB."""
    rng = random.Random(240)
    day = datetime(2026, 12, 21, tzinfo=timezone.utc)
    events = []
    for d in range(1, 15):
        for h in range(8, 18):
            stamp = day - timedelta(days=d) + timedelta(hours=h, minutes=rng.randrange(40))
            events.append((stamp, len(events)+1, 110108 if h%2 else 110109, 3))
    samples = [(2, 0, 110106, 12, "Unseen rule overnight"),
               (9, 10, 110108, 3, "Routine connection"),
               (10, 15, 110109, 3, "Routine DNS query")]
    samples += [(13, i, 110108, 3, "Repeated connection") for i in range(7)]
    for i,(hour, minute, rule, level, _) in enumerate(samples):
        events.append((day+timedelta(hours=hour,minutes=minute), 1000+i, rule, level))
    vectors = list(features(events))
    training, info = baseline(vectors, day.date())
    results = [dict(title=samples[ticket-1000][-1], stamp=stamp.isoformat(), **score(v, training))
               for stamp,ticket,v in vectors if stamp.date()==day.date()]
    return dict(model=info, rows=results)
