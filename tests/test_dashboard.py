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

    def request(self, path, payload=None, auth=True, **headers):
        if auth:
            headers["Authorization"] = self.server.key.decode()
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
        change = {"id": 1, "state": "investigating", "note": "Check event"}
        self.assertEqual(self.request("/transition", change)[0], 200)
        self.assertEqual(self.request("/transition", change)[0], 400)
        change.update(state="closed", outcome="expected")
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
