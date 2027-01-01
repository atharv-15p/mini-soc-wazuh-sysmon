from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import unittest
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
        for path in ("/", "/app.js", "/ui.css"):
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
