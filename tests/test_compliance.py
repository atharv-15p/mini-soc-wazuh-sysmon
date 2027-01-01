from datetime import datetime, timezone
import sqlite3
import unittest
from unittest.mock import patch
from scripts import compliance as c


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        c.initialize(self.db)
        now = datetime.now(timezone.utc)
        self.stamp = now.isoformat()
        self.end = int(now.timestamp())
        self.first = c.example(self.end - 3600, False)
        self.second = c.example(self.end, True)
        c.save(self.db, self.first, self.stamp)

    def test_new_and_repeated(self):
        c.save(self.db, self.first, self.stamp)
        snap = c.snapshot(self.db)
        self.assertEqual(len(snap["history"]), 1)
        self.assertNotIn("previous", snap)
        c.save(self.db, self.second, self.stamp)
        snap = c.snapshot(self.db)
        self.assertEqual(snap["rows"][0]["before"], "failed")
        self.assertEqual(snap["rows"][1]["before"], "passed")
        self.assertTrue(snap["fresh"])

    def test_incomplete_or_older(self):
        self.second["rows"].pop()
        with self.assertRaises(ValueError):
            c.save(self.db, self.second, self.stamp)
        with self.assertRaises(ValueError):
            c.save(self.db, c.example(self.end-7200, False), self.stamp)
        self.assertEqual(len(c.snapshot(self.db)["history"]), 1)

    def test_revised_benchmark(self):
        self.second["policy"]["hash_file"] = "different"
        c.save(self.db, self.second, self.stamp)
        self.assertNotIn("previous", c.snapshot(self.db))

    def test_stale(self):
        with patch.object(c, "read", side_effect=OSError()):
            self.assertIn("unavailable", c.refresh(self.db, self.stamp, False))
        self.assertFalse(c.snapshot(self.db)["fresh"])
        self.assertEqual(len(c.snapshot(self.db)["rows"]), 5)

    def test_history_limit(self):
        for n in range(35):
            c.save(self.db, c.example(self.end-35+n, False), self.stamp)
        self.assertEqual(len(c.snapshot(self.db)["history"]), 30)
