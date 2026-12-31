import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import response as ir
from scripts import intelligence as ti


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

    def test_triage_replay(self):
        ir.ingest(self.db, ir.sample(), True)
        self.assertEqual(ir.ingest(self.db, ir.sample(), True), [])
        page = ir.render(self.db, self.folder, True).read_text(encoding="utf-8")
        self.assertEqual(page.count("Automatic triage /"), 3)
        for category in ("Network", "Identity", "Defender"):
            self.assertIn(category + " |", page)

    def test_escalation(self):
        ir.ingest(self.db, ir.sample(), True)
        self.assertEqual(ir.escalate(self.db), [])
        with self.db:
            self.db.execute("UPDATE history SET stamp=datetime('now','-6 minutes')")
        self.assertEqual(ir.escalate(self.db), [(3, "critical")])
        with self.db:
            self.db.execute("UPDATE history SET stamp=datetime('now','-16 minutes')")
        self.assertEqual(ir.escalate(self.db), [(2, "high")])
        self.assertEqual(ir.escalate(self.db), [])

    def test_closed_excluded(self):
        ir.ingest(self.db, ir.sample(), True)
        ir.transition(self.db, 3, "closed", "Exercise", "expected")
        with self.db:
            self.db.execute("UPDATE history SET stamp=datetime('now','-6 minutes')")
        self.assertEqual(ir.escalate(self.db), [])

    def test_drill_isolation(self):
        self.assertEqual(ir.drill(), ["open", "investigating", "contained", "recovered", "closed"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM cases").fetchone()[0], 0)

    def test_watcher_recovers(self):
        states = []

        def tick(_):
            state = json.loads((self.folder / "health.json").read_text())["state"]
            if state not in states:
                states.append(state)
            if state == "running":
                (self.folder / "stop.request").touch()

        args = SimpleNamespace(auto=True, notify=None)
        with patch.object(ir, "live", side_effect=[OSError(), list(ir.sample())]), \
                patch.object(ir.time, "sleep", side_effect=tick):
            ir.watch(self.db, self.folder, False, args)
        self.assertEqual(states, ["retrying", "running"])
        self.assertIn("stopped", ir.health(self.folder))
        with patch.object(ir.time, "time", return_value=9999999999):
            self.assertIn("stale", ir.health(self.folder))

    def test_lock(self):
        lock = ir.sqlite3.connect(self.folder / "watcher.sqlite3")
        self.addCleanup(lock.close)
        lock.execute("BEGIN EXCLUSIVE")
        with self.assertRaisesRegex(ValueError, "already running"):
            ir.watch(self.db, self.folder, False, None)

    def test_exact_dns(self):
        event = json.loads(next(ir.sample()))
        fields = {"queryName": "Intel.MiniSOC.Test."}
        event["data"] = {"win": {"eventdata": fields}}
        intel = ti.snapshot(self.folder)
        self.assertEqual(ti.wazuh_hits(event, intel), [("Lab exercise", ti.LAB)])
        self.assertEqual(ir.ingest(self.db, [json.dumps(event)], True, intel), [(1, "low")])
        fields["queryName"] = "control-intel.minisoc.test"
        self.assertEqual(ti.wazuh_hits(event, intel), [])
        fields["queryName"] = "intel.minisoc.test.example"
        self.assertEqual(ti.wazuh_hits(event, intel), [])

    def test_watchlist_and_hash(self):
        digest = "b" * 64
        (self.folder / "watchlist.txt").write_text("# test\n" + digest + "\nexample.test")
        event = json.loads(next(ir.sample()))
        event["data"] = {"win": {"eventdata": {"hashes": "MD5=abc,SHA256=" + digest.upper()}}}
        intel = ti.snapshot(self.folder)
        self.assertEqual(ir.ingest(self.db, [json.dumps(event)], True, intel), [(1, "high")])
        self.assertEqual(self.db.execute("SELECT level FROM cases").fetchone()[0], 3)
        event["rule"]["level"] = 12
        event["id"] = "2.2"
        self.assertEqual(ir.ingest(self.db, [json.dumps(event)], True, intel), [(2, "critical")])
        self.assertEqual(ti.wazuh_hits({"data": {"http": {"hostname": "Example.test"}}}, intel),
                         [("Local watchlist", "example.test")])

    def test_tcp_minimization(self):
        intel = (set(), {"8.8.8.8", "127.0.0.1"}, "synthetic")
        addresses = ["127.0.0.1", "8.8.8.8", "1.1.1.1"]
        self.assertEqual(ir.tcp_cases(self.db, addresses, intel, True), [(1, "high")])
        self.assertFalse(ir.tcp_cases(self.db, addresses, intel, True))
        dump = "\n".join(self.db.iterdump())
        self.assertNotIn("1.1.1.1", dump)
        self.assertNotIn("127.0.0.1", dump)
        self.assertIn("Windows TCP snapshot", ir.render(self.db, self.folder, False).read_text(encoding="utf-8"))

    def test_feed_validation_and_expiry(self):
        raw = "\n".join(f"8.8.8.{n}" for n in range(1, 102)).encode()
        with patch.object(ti, "download", return_value=raw):
            self.assertEqual(ti.refresh(self.folder), 101)
        with patch.object(ti, "download", return_value=b"<html>"):
            with self.assertRaises(ValueError):
                ti.refresh(self.folder)
        self.assertEqual(len(ti.snapshot(self.folder)[1]), 101)
        with patch.object(ti.time, "time", return_value=9999999999):
            self.assertFalse(ti.snapshot(self.folder)[1])

    def test_no_feed_request_by_default(self):
        with patch.object(ti, "download") as fetch:
            ti.maintain(self.folder)
            fetch.assert_not_called()

    def test_malformed_watchlist(self):
        (self.folder / "watchlist.txt").write_text("example.test\n*.test")
        intel = ti.snapshot(self.folder)
        self.assertFalse(intel[0])
        self.assertIn("invalid", intel[2])
        self.assertFalse(ti.wazuh_hits({"data": {"win": None}}, intel))
