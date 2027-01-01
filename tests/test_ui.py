import json
from pathlib import Path
import threading
import unittest
import urllib.error
import urllib.request
from triageledger.core import InputError
from triageledger.ui import build_report, make_server

ROOT = Path(__file__).resolve().parents[1]


def fixture(name):
    return {"name":name,"text":(ROOT/"examples"/name).read_text(encoding="utf-8")}


class DashboardTests(unittest.TestCase):
    def test_build_report_selection(self):
        payload = {"current":[fixture("current.sarif"),fixture("semgrep.json")],"baseline":[fixture("baseline.json")],"title":"Test"}
        all_findings,title = build_report(payload)
        self.assertEqual(len(all_findings),4)
        self.assertEqual(title,"Test")
        payload["selection"] = [all_findings[0].identity]
        self.assertEqual(len(build_report(payload,allow_selection=True)[0]),1)
        self.assertEqual(len(build_report(payload)[0]),4)

    def test_invalid_payload(self):
        for payload in ({}, {"current":[{}]}, {"current":[fixture("current.sarif")],"title":"x"*201}):
            with self.assertRaises(InputError):build_report(payload)

    def test_http_dashboard_and_exports(self):
        with make_server(0) as server:
            thread = threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                with urllib.request.urlopen(base+"/",timeout=5) as r:
                    self.assertIn(b"Security triage dashboard",r.read())
                    self.assertIn("frame-ancestors 'none'",r.headers["Content-Security-Policy"])
                with urllib.request.urlopen(base+"/app.js",timeout=5) as r:
                    self.assertIn(b"build",r.read())
                payload = {"current":[fixture("trivy.json")],"baseline":[]}
                def post(path, origin, payload):
                    return urllib.request.urlopen(urllib.request.Request(base+path,data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","Origin":origin}),timeout=5)
                with post("/api/report",base,payload) as r:
                    report = json.load(r)
                    self.assertEqual(report["summary"]["active"],2)
                payload.update(format="csv",selection=[report["findings"][0]["identity"]])
                with post("/api/export",base,payload) as r:
                    self.assertIn("attachment",r.headers["Content-Disposition"])
                    self.assertIn(b"DEMO-0001",r.read())
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    post("/api/report","https://other.example",payload)
                self.assertEqual(ctx.exception.code,403)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(urllib.request.Request(base+"/",headers={"Host":"other.example"}),timeout=5)
                self.assertEqual(ctx.exception.code,403)
            finally:
                server.shutdown()
                thread.join(timeout=5)
