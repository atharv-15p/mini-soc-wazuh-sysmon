import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import response as ir
from test_response import identity_pair


class Playbooks(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = ir.database(Path(folder.name))
        self.addCleanup(self.db.close)

    def runs(self):
        return ir.soar.snapshot(self.db)["runs"]

    def act(self, kind, number):
        return ir.soar.action(self.db, {"action":kind, "id":number}, ir)

    def test_automatic_replay(self):
        ir.ingest(self.db, ir.sample(), True)
        ir.ingest(self.db, ir.sample(), True)
        self.assertEqual([(r["book"],r["status"]) for r in self.runs()],
                         [("PB-04","pending"),("PB-03","pending"),("PB-02","completed")])
        with self.assertRaises(ValueError):
            self.act("start", 1)

    def test_approved_marker_restore(self):
        ir.ingest(self.db, ir.sample(), True)
        self.act("approve", 3)
        self.assertEqual(self.runs()[0]["status"], "completed")
        self.assertIn("verified",self.runs()[0]["steps"][-1][1])
        self.assertEqual(self.db.execute("SELECT state FROM cases WHERE id=3").fetchone()[0],"investigating")
        with self.assertRaises(ValueError):
            self.act("approve", 3)

    def test_decline_and_close(self):
        ir.ingest(self.db, ir.sample(), True)
        with patch.object(ir,"drill") as drill:
            self.act("decline", 3)
            ir.transition(self.db, 2, "closed", "Exercise", "expected")
            for number in [1,2,3]:
                with self.assertRaises(ValueError):
                    self.act("approve", number)
            drill.assert_not_called()
        self.assertEqual([r["status"] for r in self.runs()],["declined","cancelled","completed"])

    def test_failure_retry(self):
        ir.ingest(self.db, ir.sample(), True)
        with patch.object(ir,"drill",side_effect=OSError("private error")):
            self.act("approve", 2)
        self.assertEqual(self.runs()[1]["status"], "failed")
        self.assertNotIn("private error",json.dumps(self.runs()))
        self.act("approve", 2)
        self.assertEqual(self.runs()[1]["status"], "completed")

    def test_late_correlation(self):
        pair = identity_pair()
        ir.ingest(self.db,pair[1:],True)
        ir.ingest(self.db,pair,True)
        self.assertEqual(self.runs()[0]["book"],"PB-06")
        self.assertEqual(self.runs()[-1]["status"],"cancelled")
        self.assertNotIn("S-1-5-21",json.dumps(self.runs()))

    def test_manual_and_minimal_evidence(self):
        ir.tcp_cases(self.db, ["8.8.8.8"],(set(),{"8.8.8.8"},"demo"),False)
        self.assertFalse(self.runs())
        self.act("start",1)
        self.assertEqual(self.runs()[0]["book"],"PB-05")
        self.assertNotIn("8.8.8.8",json.dumps(self.runs()))
        self.assertEqual(ir.soar.select(110101,False,None),"PB-01")
        with self.assertRaises(ValueError):
            self.act("unknown", 1)
