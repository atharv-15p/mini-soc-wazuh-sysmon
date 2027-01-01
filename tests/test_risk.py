from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts import response as ir
from scripts import risk

START = datetime(2026, 5, 1, tzinfo=timezone.utc)


def case(i, seconds=0, **options):
    item = dict(id=i, rule=110108, level=3, priority="low", outcome=None, hits=[],
                observed=(START + timedelta(seconds=seconds)).isoformat(),
                state="investigating", title="Dashboard connection")
    return {**item, **options}


class RiskTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual([risk.band(n) for n in (0,24,25,49,50,74,75,100)],
                         ["low","low","medium","medium","high","high","critical","critical"])

    def test_group_timeline(self):
        rows = [case(i,i) for i in range(1,16)]
        ranking = risk.evaluate(reversed(rows))
        self.assertEqual(ranking["active"], 15)
        self.assertEqual(len(ranking["groups"]), 1)
        self.assertEqual(ranking["groups"][0]["ids"], list(range(1,16)))
        self.assertEqual(ranking["groups"][0]["score"], 24)
        self.assertEqual(rows[-1]["risk"]["recent"], 15)

    def test_no_chaining(self):
        result = risk.evaluate([case(1), case(2,600), case(3,601), case(4,1200)])
        self.assertEqual(sorted(g["ids"] for g in result["groups"]), [[1,2],[3,4]])

    def test_conservative_grouping(self):
        rows = [case(1), case(2,state="closed",outcome="false-positive"), case(3,state="open"),
                case(4,rule=110109),case(5,hits=[("Local watchlist","example.test")],priority="high"),
                case(6,priority="medium"),case(7,level=12,priority="critical")]
        result = risk.evaluate(rows)
        self.assertEqual(result["feedback"][110108], 1)
        self.assertEqual(result["active"], 6)
        self.assertTrue(all(len(g["ids"])==1 for g in result["groups"]))
        self.assertEqual(result["groups"][0]["ids"], [7])
        self.assertEqual(rows[4]["risk"]["band"], "high")

    def test_seven_complete_dates(self):
        rows = [case(i, -86400*i, state="closed") for i in range(1,8)]
        rows += [case(i,i) for i in range(8,13)]
        risk.evaluate(rows[1:])
        self.assertIsNone(rows[-1]["risk"]["baseline"])
        risk.evaluate(rows)
        self.assertEqual(rows[-1]["risk"]["baseline"], 1)
        self.assertEqual(rows[-1]["risk"]["score"], 30)

    def test_sequence_floor_and_cap(self):
        rows = [case(1,rule=110105,level=10,origin=91,priority="critical"),
                case(2,rule=110105,level=10,origin=92,priority="critical",hits=[("IPsum","example")])]
        risk.evaluate(rows)
        self.assertEqual([row["risk"]["score"] for row in rows], [75,100])

    def test_notification_selection(self):
        with TemporaryDirectory() as tmp:
            db = ir.database(Path(tmp))
            try:
                def add(i, rule, level):
                    line = dict(id=f"1.{i}",timestamp=(START+timedelta(seconds=i)).isoformat(),
                                agent=dict(name="MiniSOC-Win"),rule=dict(id=rule,level=level))
                    return ir.ingest(db,[json.dumps(line)],True)
                first = add(1,110108,3)
                second = add(2,110108,3)
                self.assertEqual(risk.notifications(db,first+second), [(1,"low")])
                self.assertEqual(risk.notifications(db,second), [])
                urgent = add(3,110106,12)
                self.assertEqual(risk.notifications(db,second+urgent), [(3,"critical")])
                self.assertEqual(db.execute("SELECT count(*) FROM cases").fetchone()[0], 3)
            finally:
                db.close()
