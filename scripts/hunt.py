"""Private saved filters and opt-in, transient enrichment of known lab cases."""
from datetime import date
from ipaddress import ip_address
import json
import re


FIELDS = {"q", "start", "end", "priority", "rule", "technique", "state", "ioc", "source", "level"}


def saved(db):
    return [{"name": name, "filters": json.loads(body)} for name, body in
            db.execute("SELECT name,filters FROM hunts ORDER BY name COLLATE NOCASE")]


def change(db, body):
    name = body.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 48:
        raise ValueError("Invalid name")
    name = name.strip()
    with db:
        if body.get("action") == "delete":
            db.execute("DELETE FROM hunts WHERE name=?", (name,))
        elif body.get("action") == "save":
            filters = body["filters"]
            if not isinstance(filters, dict) or not set(filters) <= FIELDS:
                raise ValueError("Unknown filter")
            if any(not isinstance(v, str) or len(v) > 200 for v in filters.values()):
                raise ValueError("Invalid value")
            for field in ("start", "end"):
                if filters.get(field):
                    date.fromisoformat(filters[field])
            if filters.get("start") and filters.get("end") and filters["start"] > filters["end"]:
                raise ValueError("Invalid date range")
            db.execute("INSERT INTO hunts(name,filters) VALUES(?,?) "
                       "ON CONFLICT(name) DO UPDATE SET filters=excluded.filters",
                       (name, json.dumps(filters)))
        else:
            raise ValueError("Unknown operation")
    return saved(db)


def context(db, ir):
    """Do not import extra alerts, full logs, user names, paths or command lines."""
    known = {(event, rule): ticket for ticket, event, rule in
             db.execute("SELECT id,event,rule FROM cases WHERE rule>0")}
    results = {}
    for line in ir.live():
        try:
            alert = json.loads(line)
            key = (str(alert["id"]), int(str(alert["rule"]["id"])))
            if key not in known or alert["agent"]["name"] != "MiniSOC-Win":
                continue
            data = alert["data"]
            win = data.get("win", {})
            fields = win.get("eventdata", {})
            facts = {}
            event_id = str(win.get("system", {}).get("eventID", ""))
            if re.fullmatch(r"\d{1,6}", event_id):
                facts["eventID"] = event_id
            image = re.split(r"[/\\]", str(fields.get("image", "")))[-1]
            if re.fullmatch(r"[\w .()-]{1,90}\.exe", image, re.I):
                facts["image"] = image
            for label, raw in (("destination", fields.get("destinationIp") or data.get("dest_ip")),
                               ("source", data.get("src_ip"))):
                if isinstance(raw, str) and "%" not in raw:
                    try:
                        facts[label] = str(ip_address(raw))
                    except ValueError:
                        pass
            for label, raw in (("dns", fields.get("queryName") or data.get("dns", {}).get("rrname")),
                               ("host", data.get("http", {}).get("hostname"))):
                value = ir.ti.normalize(raw)
                if value:
                    facts[label] = value
            for part in str(fields.get("hashes", "")).split(","):
                key_name, _, value = part.partition("=")
                if key_name.strip().upper() == "SHA256" and re.fullmatch("[a-fA-F0-9]{64}", value):
                    facts["sha256"] = value.lower()
            if facts:
                results[known[key]] = facts
        except (ValueError, KeyError, AttributeError, TypeError):
            continue
    return results
