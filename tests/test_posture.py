import sqlite3
import unittest
from unittest.mock import patch

from scripts import posture as p, response as ir


class PostureTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        p.initialize(self.db)
        self.stamp = ir.now()
        self.item = dict(agent=dict(id="001", name="MiniSOC-Win", ip="private"),
                         package=dict(name="Training", version="2", path="private"),
                         vulnerability=dict(id="CVE-0000-0001", severity="High",
                                            description="private", score=dict(base=7.1, version="3.1")))

    def save(self, *items):
        return p.save(self.db, [self.item], items, self.stamp)

    def row(self):
        return p.snapshot(self.db)["rows"][0]

    def test_identity_and_redaction(self):
        second = dict(self.item, agent=dict(id="002", name="Other"))
        self.assertEqual(self.save(self.item, self.item, second), 2)
        self.assertNotIn("private", str(p.snapshot(self.db)))
        self.assertEqual(self.row()["score"], 7.1)
        self.assertEqual(self.row()["scale"], "3.1")

    def test_absence_and_return(self):
        self.save(self.item)
        body = dict(id=1, revision=1, stage="Awaiting verification", note="Change 1")
        p.change(self.db, "owner", body, self.stamp)
        self.save(self.item)
        self.assertEqual(self.row()["stage"], body["stage"])
        self.save()
        self.assertFalse(self.row()["present"])
        self.assertEqual(self.row()["history"][0][2], "No longer reported")
        with self.assertRaises(ValueError):
            p.change(self.db, "owner", dict(body, revision=self.row()["revision"]), self.stamp)
        self.save(self.item)
        self.assertEqual(self.row()["stage"], "Open")
        self.assertEqual(len(self.row()["history"]), 4)

    def test_failed_import_preserves_history(self):
        self.save(self.item)
        with patch.object(p, "report", side_effect=OSError()):
            self.assertIn("unavailable", p.refresh(self.db, self.stamp))
        self.assertTrue(self.row()["present"])
        self.assertFalse(p.snapshot(self.db)["fresh"])
        self.assertEqual(len(self.row()["history"]), 1)

    def test_incomplete_reports(self):
        data = dict(timed_out=False, _shards=dict(total=1, successful=1, failed=0),
                    hits=dict(total=dict(value=1, relation="eq"), hits=[dict(_source=self.item)]))
        self.assertEqual(p.complete(data), [self.item])
        for item in (dict(data, timed_out=True), dict(data, _shards=dict(total=0)),
                     dict(data, hits=dict(total=dict(value=2, relation="eq"), hits=[]))):
            with self.assertRaises(ValueError):
                p.complete(item)

    def test_score_and_unrated(self):
        self.item["vulnerability"]["score"]["base"] = 11
        with self.assertRaises(ValueError):
            self.save(self.item)
        del self.item["vulnerability"]["score"]
        self.save(self.item)
        self.assertIsNone(self.row()["score"])

    def test_unrated_wazuh_marker(self):
        self.item["vulnerability"]["score"] = dict(base=-1.0, version="-")
        self.save(self.item)
        self.assertIsNone(self.row()["score"])
        self.assertEqual(self.row()["scale"], "")
        self.item["vulnerability"]["score"]["version"] = "3.1"
        with self.assertRaises(ValueError):
            self.save(self.item)

    def test_invalid_update(self):
        self.save(self.item)
        for note in ("", " "*2, "x"*501, None):
            with self.assertRaises(ValueError):
                p.change(self.db, "owner", dict(id=1, revision=1, stage="Planned", note=note), self.stamp)
        self.assertEqual(self.row()["stage"], "Open")
