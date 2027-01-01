"""Curated ATT&CK context and a same-account sequence for the Mini SOC queue."""
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

RULES = Path(__file__).resolve().parents[1] / "config" / "mini_soc.xml"
CATALOG = {
    "T1059.003": ("Windows Command Shell", "Execution", "Lab exercise"),
    "T1059.001": ("PowerShell", "Execution", "Lab exercise"),
    "T1136": ("Create Account", "Persistence", "Account change"),
    "T1098.007": ("Additional Local or Domain Groups", "Persistence / Privilege Escalation", "Account change"),
}
MAPPING = {int(rule.attrib["id"]): rule.findtext("mitre/id")
           for rule in ET.parse(RULES).findall("rule") if rule.find("mitre/id") is not None}


def overview(rows):
    cards = []
    for rule, technique in MAPPING.items():
        name, tactics, scope = CATALOG[technique]
        total = sum(row["rule"] == rule for row in rows)
        url = "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
        cards.append(f'<article><small>{scope}</small><br><a href="{url}">{technique}</a>'
                     f'<br><strong>{name}</strong><br>{tactics}<br>Rule {rule} · {total} '
                     f'{"case" if total == 1 else "cases"}</article>')
    return ('<h2>MITRE ATT&amp;CK</h2><p>Rule context across all cases, including closed cases. '
            'Counts do not indicate confirmed attacks.</p><section>' + "".join(cards) + '</section>')


def navigator():
    return {
        "name": "Mini SOC | Rule context", "domain": "enterprise-attack",
        "versions": {"navigator": "4.9.0", "layer": "4.5"},
        "description": "Lab exercises and account change signals. No incident data or coverage score.",
        "techniques": [
            {"techniqueID": tid, "color": "#60ebcd" if scope == "Account change" else "#8bbcf5",
             "comment": f"Rule {rule} / {scope} / {name}"}
            for rule, tid in MAPPING.items() for name, _, scope in [CATALOG[tid]]
        ] + [{"techniqueID": parent, "showSubtechniques": True} for parent in ("T1059", "T1098")],
        "legendItems": [{"label": "Lab exercise", "color": "#8bbcf5"},
                        {"label": "Account change", "color": "#60ebcd"}],
    }


def identity_event(alert, rule, stamp, event):
    """Extract join fields only in memory. Reject ambiguous or missing identifiers."""
    if rule not in (110104, 110105):
        return
    try:
        win = alert["data"]["win"]
        fields = win["eventdata"]
        if str(win["system"]["eventID"]) != ("4720" if rule == 110104 else "4732"):
            return
        if rule == 110105 and fields["targetSid"] != "S-1-5-32-544":
            return
        sid = fields["targetSid" if rule == 110104 else "memberSid"]
        agent = alert["agent"]["id"]
        if re.fullmatch(r"S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}", sid) and agent:
            return (str(agent), sid, stamp, rule, event)
    except (KeyError, TypeError):
        return


def correlate(db, events, stamp):
    """Match the latest preceding creation for each group change in this batch."""
    created = {}
    promoted = []
    for agent, sid, when, rule, event in sorted(events):
        key = agent, sid
        if rule == 110104:
            created[key] = (when, event)
            continue
        if key not in created:
            continue
        earlier, origin = created[key]
        delta = (when - earlier).total_seconds()
        if not 0 <= delta <= 600:
            continue
        source = db.execute("SELECT id FROM cases WHERE event=?", (origin,)).fetchone()[0]
        ticket, state = db.execute("SELECT id,state FROM cases WHERE event=?", (event,)).fetchone()
        if state not in ("open", "investigating"):
            continue
        changed = db.execute("INSERT OR IGNORE INTO sequences VALUES(?,?)", (ticket, source))
        if changed.rowcount:
            db.execute("UPDATE cases SET priority='critical' WHERE id=?", (ticket,))
            note = (f"DE-01 / New account in Administrators after {delta:.1f}s. "
                    f"Review creation case #{source} and verify provisioning approval.")
            db.execute("INSERT INTO history VALUES(NULL,?,?,?,?)", (ticket, stamp, state, note))
            promoted.append(ticket)
    return promoted


if __name__ == "__main__":
    print(json.dumps(navigator(), indent=2))
