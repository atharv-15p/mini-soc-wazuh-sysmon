import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import response as ir


class ResponseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.db = ir.database(self.folder)
        self.addCleanup(self.db.close)

    def test_replay(self):
        self.assertEqual(ir.ingest(self.db, ir.sample()), [(1, "low"), (2, "high"), (3, "critical")])
        self.assertEqual(ir.ingest(self.db, ir.sample()), [])
        self.assertEqual(self.db.execute("select count(*) from history").fetchone()[0], 3)

    def test_scoping(self):
        event = json.loads(next(ir.sample()))
        lines = [b"broken", "null", "{}", json.dumps(dict(event, agent=dict(name="other"))),
                 json.dumps(dict(event, rule=dict(id=9000, level=12))),
                 json.dumps(dict(event, id="<tag>"))]
        self.assertEqual(ir.ingest(self.db, lines), [])

    def test_wazuh_time_and_priority(self):
        event = json.loads(next(ir.sample()))
        lines = [json.dumps(dict(event, id=f"1.{i}", timestamp="2026-12-28T13:18:14.261+0530",
                                 rule=dict(id=110104, level=i))) for i in (5, 6, 9, 10, 11, 12)]
        self.assertEqual([p for _, p in ir.ingest(self.db, lines)],
                         ["low", "medium", "medium", "high", "high", "critical"])

    def test_case_history(self):
        ir.ingest(self.db, ir.sample())
        for state in ["investigating", "contained", "recovered", "closed"]:
            ir.transition(self.db, 1, state, "<script>", "confirmed" if state == "closed" else None)
        html = ir.render(self.db, self.folder, True).read_text(encoding="utf-8")
        self.assertIn("closed confirmed", html)
        self.assertEqual(html.count("&lt;script&gt;"), 4)
        self.assertNotIn("<script>", html)

    def test_invalid_steps(self):
        ir.ingest(self.db, ir.sample())
        for state, note, outcome in [("closed", "skip", "expected"), ("investigating", " ", None),
                                     ("investigating", "early", "confirmed")]:
            with self.assertRaises(ValueError):
                ir.transition(self.db, 1, state, note, outcome)
        ir.transition(self.db, 1, "investigating", "reviewed")
        with self.assertRaises(ValueError):
            ir.transition(self.db, 1, "closed", "missing outcome")
        ir.transition(self.db, 1, "closed", "lab marker", "expected")
        self.assertEqual(ir.ingest(self.db, ir.sample()), [])

    @patch("scripts.response.subprocess.run")
    def test_notification_batch(self, run):
        new = ir.ingest(self.db, ir.sample())
        ir.notify(new[:1], "high")
        run.assert_not_called()
        ir.notify(new, "high")
        run.assert_called_once()
        self.assertIn("2 new case(s)", run.call_args.args[0][-1])

    def test_privacy(self):
        event = dict(json.loads(next(ir.sample())), full_log="sensitive payload")
        ir.ingest(self.db, [json.dumps(event)])
        self.assertNotIn("sensitive payload", "\n".join(self.db.iterdump()))
