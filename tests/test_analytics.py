from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import analytics as a
from scripts import response as ir


class AnalyticsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.db = ir.database(self.folder)
        self.addCleanup(self.db.close)
        self.end = datetime(2026, 2, 1, 12, tzinfo=timezone.utc)
        self.alert = dict(id="123456.900", timestamp="2026-02-01T10:00:01.250+0000",
                          agent=dict(name="MiniSOC-Win"), rule=dict(id=110108, level=3),
                          data=dict(win=dict(system=dict(systemTime="2026-02-01T10:00:00.2500000Z"))))

    def insert(self):
        with patch.object(ir, "now", return_value="2026-02-01T10:00:30+00:00"):
            ir.ingest(self.db, [json.dumps(self.alert)], True)

    def stats(self):
        return a.summarize(a.records(self.db), self.end, 28)

    def test_empty(self):
        self.assertEqual(self.stats()["means"]["MTTD"], ("N/A", 0))
        self.assertEqual(self.stats()["total"], 0)

    def test_first_manual_response(self):
        self.insert()
        self.assertEqual(self.stats()["means"]["MTTR"], ("N/A", 0))
        with patch.object(ir, "now", return_value="2026-02-01T10:01:00+00:00"):
            ir.transition(self.db, 1, "contained", "private memo")
        self.assertEqual(self.stats()["means"]["MTTR"], ("30.00s", 1))
        self.assertEqual(self.stats()["means"]["MTTD"], ("1.00s", 1))
        self.assertEqual(self.stats()["means"]["Closure"], ("N/A", 0))

    def test_missing_reversed_and_replay(self):
        self.alert["data"] = {}
        self.insert()
        self.assertEqual(self.stats()["means"]["MTTD"], ("N/A", 0))
        self.alert["data"] = dict(win=dict(system=dict(systemTime="2026-02-01T10:00:02Z")))
        self.insert()
        self.assertEqual(self.stats()["means"]["MTTD"], ("N/A", 0))
        self.assertEqual(self.stats()["total"], 1)

    def test_bounds(self):
        self.insert()
        row = dict(a.records(self.db)[0])
        rows = [dict(row, opened=when) for when in ("2026-01-04T23:59:59Z",
                "2026-01-05T00:00:00Z","2026-02-01T12:00:01Z","2026-02-01T12:00:00Z")]
        stats = a.summarize(rows, self.end, 28)
        self.assertEqual([n for _,n in a.buckets(stats, 7)], [1,0,0,1])

    def test_exports(self):
        self.insert()
        ir.transition(self.db, 1, "closed", "private memo", "expected")
        path = a.generate(self.db, self.folder, True, ir.atomic_write)
        self.assertTrue(path.read_bytes().startswith(b"%PDF"))
        html = (self.folder / "analytics.html").read_text(encoding="utf-8")
        self.assertIn("Synthetic demo", html)
        self.assertNotIn("private memo", html)
        self.assertNotIn(self.alert["id"], html)
        with patch.object(a, "pdf") as pdf:
            a.generate(self.db, self.folder, True, ir.atomic_write)
            pdf.assert_not_called()
            a.generate(self.db, self.folder, True, ir.atomic_write, force=True)
            pdf.assert_called_once()

    def test_time_precision(self):
        self.assertIsNone(a.utc("2026-02-01"))
        self.assertEqual(a.utc("2026-02-01T15:00:00+05:00"), a.utc("2026-02-01T10:00:00Z"))
        self.assertIsNone(a.source_time({"data": None}))
