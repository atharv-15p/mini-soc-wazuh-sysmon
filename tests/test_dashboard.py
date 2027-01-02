from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from scripts import response as ir


class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        db = ir.database(self.folder)
        ir.ingest(db, ir.sample())
        db.close()
        self.server = ir.dashboard.Dashboard(self.folder, ir, True)
        self.addCleanup(self.server.stop)
        self.key = self.server.key.decode()
        self.credentials = dict(name="owner", password="isolated test fixture")
        code, raw = self.request("/setup", self.credentials)
        self.assertEqual(code, 200)
        self.key = "Bearer " + json.loads(raw)["token"]

    def request(self, path, payload=None, auth=True, **headers):
        if auth:
            headers["Authorization"] = self.key
        if payload is not None:
            headers.setdefault("Origin", self.server.url)
            headers["Content-Type"] = "application/json"
        client = HTTPConnection(self.server.host, timeout=8)
        try:
            client.request("GET" if payload is None else "POST", path,
                           None if payload is None else json.dumps(payload), headers)
            response = client.getresponse()
            return response.status, response.read()
        finally:
            client.close()

    def test_compliance_report(self):
        self.assertEqual(self.request("/compliance", auth=False)[0], 401)
        self.assertIsNone(json.loads(self.request("/compliance")[1]))
        db = ir.database(self.folder)
        ir.compliance.refresh(db, ir.now(), True)
        db.close()
        self.create_session("viewer")
        code, payload = self.request("/compliance")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(payload)["rows"]), 5)
        self.assertEqual(self.request("/compliance", {})[0], 404)

    def test_private_api(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(self.request("/api", auth=False)[0], 401)
        self.assertEqual(self.request("/api", Host="example.test")[0], 403)
        self.assertEqual(self.request("/report", {}, Origin="https://example.test")[0], 403)
        self.assertEqual(self.request("/transition", {}, auth=False)[0], 401)
        self.assertEqual(self.request("/cases.sqlite3")[0], 404)
        self.assertEqual(self.request("/Launch.html")[0], 404)

    def test_assets(self):
        for path in ("/", "/app.js", "/hunt.js", "/soar.js", "/anomaly.js", "/ui.css"):
            code, body = self.request(path, auth=False)
            self.assertEqual(code, 200)
            self.assertNotIn(self.server.key[7:], body)

    def test_incident(self):
        change = {"id": 1, "revision": 1, "state": "investigating", "note": "Check event"}
        self.assertEqual(self.request("/transition", change)[0], 200)
        self.assertEqual(self.request("/transition", change)[0], 400)
        change.update(revision=4, state="closed", outcome="expected")
        self.assertEqual(self.request("/transition", change)[0], 200)
        data = json.loads(self.request("/api")[1])
        self.assertEqual(data["cases"][-1]["state"], "closed")
        self.assertEqual(data["windows"]["28"]["outcomes"]["expected"], 1)
        self.assertTrue(data["demo"])

    def test_report(self):
        code, body = self.request("/report", {})
        self.assertEqual(code, 200)
        path = "/" + json.loads(body)
        self.assertEqual(self.request(path, auth=False)[0], 401)
        self.assertTrue(self.request(path)[1].startswith(b"%PDF"))
        self.assertEqual(self.request("/report-invalid.pdf")[0], 404)

    def test_model_demo_is_private_and_separate(self):
        self.assertEqual(self.request("/anomaly-demo",auth=False)[0],401)
        demo=json.loads(self.request("/anomaly-demo")[1])
        self.assertEqual(len(demo["rows"]),10)
        live=json.loads(self.request("/api")[1])
        self.assertEqual(live["anomaly"]["scores"],{})
        self.assertEqual(len(live["cases"]),3)

    def test_playbook_permissions(self):
        body = {"action":"start","id":2}
        self.assertEqual(self.request("/soar",body,auth=False)[0],401)
        self.assertEqual(self.request("/soar",body,Origin="https://example.test")[0],403)
        self.assertEqual(self.request("/soar",body)[0],200)
        self.assertEqual(self.request("/soar",body)[0],400)
        self.assertEqual(self.request("/soar",{"action":"decline","id":1})[0],200)
        self.assertEqual(json.loads(self.request("/api")[1])["soar"]["runs"][0]["status"],"declined")

    def test_save_restore_delete(self):
        body = {"action": "save", "name": "Shell", "filters": {"technique": "T1059.003"}}
        self.assertEqual(self.request("/hunt", body, auth=False)[0], 401)
        self.assertEqual(self.request("/hunt", body)[0], 200)
        body.update(name="shell", filters={"priority": "high"})
        self.assertEqual(self.request("/hunt", body)[0], 200)
        saved = json.loads(self.request("/api")[1])["hunts"]
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["filters"], body["filters"])
        body.update(action="delete")
        self.assertEqual(json.loads(self.request("/hunt", body)[1]), [])
        self.assertEqual(len(json.loads(self.request("/api")[1])["cases"]), 3)

    def test_invalid_search(self):
        for filters in ({"other": "invalid"}, {"q": "x"*201}, {"start": "invalid"},
                        {"start": "2026-02-02", "end": "2026-02-01"}, {"q": []}):
            self.assertEqual(self.request("/hunt", {"name": "demo", "action": "save",
                                                     "filters": filters})[0], 400)

    def test_context_scope(self):
        with patch.object(ir, "live") as live:
            self.assertEqual(self.request("/context", {}, auth=False)[0], 401)
            self.assertEqual(self.request("/context", {})[0], 403)
            live.assert_not_called()
            self.server.demo = False
            event = json.loads(next(ir.sample()))
            event["data"] = {"win":{"system":{"eventID":"3"}, "eventdata":{
                "image": "C:/private/app.exe", "destinationIp": "127.0.0.1",
                "commandLine":"private", "user":"private", "hashes":"SHA256="+"a"*64}}}
            live.return_value = [b"bad",json.dumps(event)]
            code, raw = self.request("/context", {})
            self.assertEqual(code, 200)
            self.assertNotIn(b"private", raw)
            fields = json.loads(raw)["1"]
            self.assertEqual(fields["image"], "app.exe")
            self.assertEqual(fields["sha256"], "a"*64)
            self.assertEqual(fields["destination"], "127.0.0.1")
            event["agent"]["name"] = "external"
            live.return_value = [json.dumps(event)]
            self.assertEqual(json.loads(self.request("/context", {})[1]), {})
            live.side_effect = OSError()
            self.assertEqual(self.request("/context", {})[0], 503)

    def create_session(self, role):
        credentials = dict(name="second", password="another isolated fixture")
        self.assertEqual(self.request("/users", dict(credentials, action="create", role=role))[0], 200)
        code, raw = self.request("/login", credentials, auth=False)
        self.assertEqual(code, 200)
        self.key = "Bearer " + json.loads(raw)["token"]
        return credentials

    def test_launcher_cannot_read_or_repeat_setup(self):
        self.key = self.server.key.decode()
        self.assertEqual(self.request("/api")[0], 401)
        self.assertEqual(self.request("/setup", self.credentials)[0], 403)
        self.assertEqual(self.request("/setup", self.credentials, auth=False)[0], 403)

    def test_viewer_boundaries(self):
        self.create_session("viewer")
        self.assertEqual(self.request("/api")[0], 200)
        self.assertEqual(self.request("/users")[0], 403)
        for route in ("remediation", "case", "users", "report", "transition", "endpoint", "context", "hunt", "soar"):
            self.assertEqual(self.request("/"+route, {})[0], 403, route)
        self.assertEqual(self.request("/logout", {})[0], 200)
        self.assertEqual(self.request("/api")[0], 401)

    def test_analyst_and_audit(self):
        admin = self.key
        self.create_session("analyst")
        self.assertEqual(self.request("/transition", dict(id=1, revision=1, state="investigating", note="private note"))[0], 200)
        self.assertEqual(self.request("/users", dict(action="role", name="second", role="admin"))[0], 403)
        self.assertEqual(self.request("/endpoint", {})[0], 403)
        self.key = admin
        raw = self.request("/users")[1]
        for value in (b"private note", b"fixture", b"digest", b"salt"):
            self.assertNotIn(value, raw)
        self.assertTrue(any(r["action"] == "transition" and r["actor"] == "second"
                            for r in json.loads(raw)["audit"]))

    def test_disable_and_last_admin(self):
        admin = self.key
        creds = self.create_session("viewer")
        second, self.key = self.key, admin
        self.assertEqual(self.request("/users", dict(action="disable", name="OWNER"))[0], 400)
        self.assertEqual(self.request("/users", dict(action="disable", name="second"))[0], 200)
        self.key = second
        self.assertEqual(self.request("/api")[0], 401)
        self.assertEqual(self.request("/login", creds, auth=False)[0], 401)

    def test_role_change_reset_and_expiry(self):
        admin = self.key
        creds = self.create_session("analyst")
        second, self.key = self.key, admin
        self.assertEqual(self.request("/users", dict(action="role", name="second", role="viewer"))[0], 200)
        self.assertEqual(self.request("/users", dict(action="reset", name="second", password="replacement fixture"))[0], 200)
        self.assertEqual(self.request("/login", creds, auth=False)[0], 401)
        self.key = second
        self.assertEqual(self.request("/api")[0], 401)
        self.key = admin
        with patch("time.monotonic", return_value=10**12):
            self.assertEqual(self.request("/api")[0], 401)

    def test_password_and_throttle(self):
        body = dict(current=self.credentials["password"], password="short")
        self.assertEqual(self.request("/password", body)[0], 400)
        body["password"] = "changed isolated fixture"
        self.assertEqual(self.request("/password", body)[0], 200)
        self.assertEqual(self.request("/api")[0], 401)
        with patch.object(ir.dashboard.access, "password_hash", return_value=b"wrong"):
            for _ in range(8):
                self.assertEqual(self.request("/login", self.credentials, auth=False)[0], 401)
            self.assertEqual(self.request("/login", self.credentials, auth=False)[0], 429)

    def test_shared_case(self):
        admin = self.key
        self.create_session("analyst")
        payload = dict(action="assign", id=1, owner="owner", actor="owner", revision=1)
        self.assertEqual(self.request("/case", payload)[0], 200)
        self.key = admin
        self.assertEqual(self.request("/case", payload)[0], 409)
        self.assertEqual(self.request("/transition", dict(id=1, state="investigating",
                                                         revision=1, note="stale"))[0], 400)
        case = json.loads(self.request("/api")[1])["cases"][-1]
        self.assertEqual(case["owner"], "owner")
        self.assertEqual(case["history"][-1][3], "second")
        self.assertEqual(self.request("/case", dict(action="comment", note="findings",
                                                    id=1, revision=case["revision"]))[0], 200)
        case = json.loads(self.request("/api")[1])["cases"][-1]
        self.assertEqual(case["history"][-1][3], "owner")
        self.assertIsNone(case["responded"])
        self.assertNotIn(b"findings", self.request("/users")[1])

    def test_owner_eligibility(self):
        admin = self.key
        self.create_session("viewer")
        self.key = admin
        for name in ("second", "missing"):
            self.assertEqual(self.request("/case", dict(action="assign", id=1, revision=1, owner=name))[0], 409)
        self.assertEqual(self.request("/case", dict(action="comment", id=1, revision=1, note="  "))[0], 409)
        self.assertEqual(self.request("/case", dict(action="comment", id=1, revision=1, note="a"*501))[0], 409)

    def test_escalation_lifecycle(self):
        def current():
            return json.loads(self.request("/api")[1])["cases"][0]
        for action, expected in (("escalate", True), ("review", False), ("acknowledge", False)):
            self.assertEqual(self.request("/case", dict(id=3, revision=current()["revision"],
                                                        action=action, note="lab"))[0], 200)
            self.assertEqual(current()["escalated"], expected)
        self.assertEqual(current()["sla"], "Met")
        self.assertEqual(self.request("/case", dict(id=3, revision=current()["revision"],
                                                    action="acknowledge"))[0], 409)
        for state in ("investigating", "closed"):
            self.assertEqual(self.request("/transition", dict(id=3, revision=current()["revision"],
                             state=state, outcome="expected" if state=="closed" else None, note="lab"))[0], 200)
        self.assertEqual(self.request("/case", dict(id=3, revision=current()["revision"],
                                                    action="comment", note="late edit"))[0], 409)

    def test_remediation_authorship_and_stale_writes(self):
        db = ir.database(self.folder)
        ir.posture.demo(db, ir.now())
        db.close()
        self.create_session("analyst")
        row = json.loads(self.request("/api")[1])["posture"]["rows"][0]
        change = dict(id=row["id"], revision=row["revision"], actor="owner",
                      stage="Planned", note="Check approved update")
        self.assertEqual(self.request("/remediation", change)[0], 200)
        self.assertEqual(self.request("/remediation", change)[0], 409)
        row = json.loads(self.request("/api")[1])["posture"]["rows"][0]
        self.assertEqual(row["history"][0][1], "second")
        self.assertEqual(row["stage"], "Planned")
        self.assertEqual(row["present"], 1)

    def test_command_center_and_briefings(self):
        self.assertEqual(self.request("/briefing-7.pdf", auth=False)[0], 401)
        self.assertEqual(self.request("/briefing-10.pdf")[0], 404)
        self.create_session("viewer")
        data = json.loads(self.request("/api")[1])
        summary = data["command"]
        self.assertEqual((summary["active"], summary["urgent"], summary["unassigned"]), (3, 2, 3))
        for field in ("online", "benchmark", "findings", "severe"):
            self.assertIsNone(summary[field])
        for days in (7, 28, 84):
            series = data["windows"][str(days)]["activity"]
            self.assertEqual(len(series), days)
            self.assertEqual(sum(p[1] for p in series), 3)
            code, body = self.request(f"/briefing-{days}.pdf")
            self.assertEqual(code, 200)
            self.assertTrue(body.startswith(b"%PDF"))
        self.assertFalse(list(self.folder.glob("briefing-*.pdf")))

    def test_command_center_stale_and_closed(self):
        db = ir.database(self.folder)
        ir.transition(db, 3, "investigating", "private test note")
        ir.transition(db, 3, "closed", "test complete", "expected")
        ir.posture.demo(db, ir.now())
        ir.compliance.refresh(db, ir.now(), True)
        with db:
            db.execute("UPDATE posture_sync SET available=0")
            db.execute("UPDATE assessment_sync SET available=0")
        db.close()
        data = json.loads(self.request("/api")[1])
        summary = data["command"]
        self.assertEqual(summary["active"], 2)
        self.assertEqual(summary["urgent"], 1)
        self.assertEqual(summary["findings"], 3)
        self.assertFalse(summary["postureFresh"])
        self.assertFalse(summary["benchmark"]["fresh"])
        self.assertEqual(summary["benchmark"]["score"], 50)
        self.assertEqual(sum(p[2] for p in data["windows"]["7"]["activity"]), 1)
        self.assertNotIn("private test note", json.dumps(summary))

    def test_activity_counts_closures_by_utc_day(self):
        from datetime import datetime, timezone
        now = datetime(2027, 1, 12, 16, tzinfo=timezone.utc)
        rows = [dict(opened="2026-11-01T00:00:00Z", closed="2027-01-06T01:00:00Z"),
                dict(opened="2027-01-07T02:00:00+05:30", closed="2027-01-13T00:00:00Z")]
        result = ir.dashboard.command_center.activity(rows, now, 7, ir.analytics.utc)
        self.assertEqual(result[0], ["2027-01-06", 1, 1])
        self.assertEqual(sum(x+y for _, x, y in result), 2)
