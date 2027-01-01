from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts import fleet, response as ir, hunt

LIST = b"""ID: 000, Name: manager (server), IP: local, Active/Local
ID: 001, Name: MiniSOC-Win, IP: any, Active
ID: 002, Name: Lab-02, IP: any, Disconnected
ID: 003, Name: Lab-03, IP: any, Never connected"""


def alert(number, name, event="20.1"):
    return json.dumps(dict(agent=dict(id=number, name=name), id=event, timestamp=ir.now(),
                           rule=dict(id=110108, level=3),
                           data=dict(win=dict(system=dict(eventID="3")))))


class FleetTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.db = ir.database(self.folder)
        self.addCleanup(self.db.close)
        self.lines = [alert("001", "MiniSOC-Win"), alert("002", "Lab-02")]

    def test_overlap_and_replay(self):
        new = ir.ingest(self.db, self.lines * 2, True)
        self.assertEqual(len(new), 2)
        self.assertEqual(len(ir.risk.notifications(self.db, new)), 2)
        snap = ir.dashboard.snapshot(self.db, self.folder, ir, False)
        self.assertEqual(len(snap["ranking"]["groups"]), 2)
        self.assertEqual([c["risk"]["recent"] for c in snap["cases"]], [1, 1])
        for row in self.db.execute("SELECT evidence FROM runs"):
            self.assertEqual(json.loads(row[0])["previous_hour"], 0)
        with patch.object(ir, "live", return_value=self.lines[1:]):
            self.assertEqual(hunt.context(self.db, ir), {2: {"eventID": "3"}})

    def test_invalid_agent(self):
        self.assertEqual(ir.ingest(self.db, [alert("000", "manager"), alert("x", "lab"),
                                             alert("002", "<bad>"), alert(None, "lab")]), [])

    @patch("scripts.fleet.subprocess.run")
    def test_inventory(self, run):
        run.return_value.stdout = LIST
        self.assertIn("1/3", fleet.refresh(self.db))
        fleet.manage(self.db, dict(endpoint="002:Lab-02", team="Support", importance="Critical"))
        run.return_value.stdout = LIST.splitlines()[0]
        fleet.refresh(self.db)
        row = fleet.snapshot(self.db)["rows"][1]
        self.assertEqual((row["team"], row["status"]), ("Support", "Not listed"))
        run.return_value.stdout = b"bad"
        fleet.refresh(self.db)
        self.assertEqual(fleet.snapshot(self.db)["rows"][1]["status"], "Unknown")

    def test_labels(self):
        ir.ingest(self.db, self.lines)
        for name, team in [(fleet.LOCAL, "<bad>"), ("999:Unknown", "Test")]:
            with self.assertRaises(ValueError):
                fleet.manage(self.db, dict(endpoint=name, team=team, importance="Standard"))

    def test_independent_training(self):
        ir.ingest(self.db, self.lines)
        self.db.execute("UPDATE cases SET observed=datetime('now','-1 day') WHERE id=2")
        models = ir.anomaly.refresh(self.db, datetime.now(timezone.utc))["endpoints"]
        self.assertEqual(models[fleet.LOCAL]["count"], 0)
        self.assertEqual(models["002:Lab-02"]["count"], 1)

    def test_upgrade(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("CREATE TABLE cases(rule,observed,event); INSERT INTO cases VALUES(1,2,3);")
        fleet.initialize(db)
        fleet.initialize(db)
        self.assertEqual(db.execute("SELECT endpoint,event FROM cases").fetchone(), (fleet.LOCAL, 3))
