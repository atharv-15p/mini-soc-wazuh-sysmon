from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from scripts import anomaly as ml
from scripts import response as ir


class DetectionTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = ir.database(Path(tmp.name))
        self.addCleanup(self.db.close)
        self.now = datetime(2026, 12, 21, 20, tzinfo=timezone.utc)

    def event(self, i, days, hour=9, rule=110108, level=3):
        stamp = self.now.replace(hour=hour) - timedelta(days=days)
        self.db.execute("""INSERT INTO cases(event,observed,rule,level,priority)
                         VALUES(?,?,?,?,?)""", (f"1.{i}", stamp.isoformat(), rule, level, "low"))

    def seed(self, count=56, dates=7):
        for i in range(count):
            self.event(i, i%dates + 1, 8+i//dates)
        self.db.commit()

    def test_minimum_dates(self):
        self.seed(60,6)
        self.assertFalse(ml.refresh(self.db,self.now)["ready"])
        self.event(100,7)
        self.assertTrue(ml.refresh(self.db,self.now)["ready"])

    def test_minimum_samples_and_cutoff(self):
        self.seed(49)
        self.event(100,31)
        self.event(101,0)
        self.assertFalse(ml.refresh(self.db,self.now)["ready"])
        self.event(102,30)
        info=ml.refresh(self.db,self.now)
        self.assertEqual(info["count"],50)
        self.assertTrue(info["ready"])

    def test_novelty_replay_and_isolation(self):
        self.seed()
        self.event(100,0,9)
        self.event(101,0,2,110106,12)
        self.event(102,0,23)
        self.db.commit()
        before=[tuple(r) for r in self.db.execute("SELECT * FROM cases")]
        first=ml.refresh(self.db,self.now)
        results=ml.snapshot(self.db)["scores"]
        self.assertFalse(results[57]["flagged"])
        self.assertTrue(results[58]["flagged"])
        self.assertIn("Rule ID",results[58]["reasons"])
        self.assertNotIn(59,results)
        self.assertEqual(first["count"],56)
        ml.refresh(self.db,self.now+timedelta(minutes=5))
        self.assertEqual(results,ml.snapshot(self.db)["scores"])
        self.assertEqual(before,[tuple(r) for r in self.db.execute("SELECT * FROM cases")])
        self.assertEqual(ir.soar.snapshot(self.db)["runs"],[])

    def test_no_self_neighbor(self):
        v=(110108,0,0,1,0,0)
        other=(110108,1,0,1,0,0)
        train=(v,)+(other,)*5
        self.assertEqual(ml.neighbors(v,train,0)[0],1)
        self.assertEqual(ml.neighbors(v,train)[0],.8)

    def test_burst_window(self):
        rows=[(self.now+timedelta(seconds=i),i,110108,3) for i in (0,600,601)]
        points=list(ml.features(reversed(rows)))
        self.assertEqual(points[0][2][-1],0)
        self.assertGreater(points[1][2][-1],0)
        self.assertEqual(points[1][2][-1],points[2][2][-1])

    def test_bounded_training(self):
        self.seed(300,30)
        info=ml.refresh(self.db,self.now)
        self.assertEqual(info["count"],256)
        self.assertEqual(info["days"],30)

    def test_held_out_examples(self):
        result=ml.exercise()
        self.assertEqual(result["model"]["count"],140)
        self.assertTrue(result["rows"][0]["flagged"])
        self.assertFalse(result["rows"][1]["flagged"])
        self.assertFalse(result["rows"][2]["flagged"])
        self.assertTrue(result["rows"][-1]["flagged"])
        self.assertIn("Same-rule burst",result["rows"][-1]["reasons"])
