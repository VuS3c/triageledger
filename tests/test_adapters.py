import json
from pathlib import Path
import unittest
from triageledger.core import InputError, load, parse_document, compare

ROOT = Path(__file__).resolve().parents[1]

class AdapterTests(unittest.TestCase):
    def test_semgrep_example(self):
        f, = load(ROOT / "examples/semgrep.json")
        self.assertEqual((f.tool, f.severity, f.line), ("Semgrep", "medium", 8))

    def test_bandit_example(self):
        f, = load(ROOT / "examples/bandit.json")
        self.assertEqual((f.tool, f.severity, f.line), ("Bandit", "low", 15))
        self.assertIn("Scanner confidence", f.message)

    def test_trivy_example(self):
        items = load(ROOT / "examples/trivy.json")
        self.assertEqual(len(items), 2)
        self.assertIn("Fixed version: 1.1.0", items[0].message)
        self.assertIn("Scanner remediation", items[1].message)
        self.assertEqual(items[1].line, 6)

    def test_empty_reports(self):
        for data in ({"version":"1.0.0","results":[]},{"metrics":{},"results":[]},{"SchemaVersion":2,"ArtifactName":"demo","Results":None}):
            self.assertEqual(parse_document(data), [])

    def test_semgrep_ignored_and_snippets(self):
        data = {"version":"1","results":[{"check_id":"R","extra":{"is_ignored":True}}, {"check_id":"S","path":"x.py","start":{"line":1},"extra":{"severity":"ERROR","message":"Synthetic","lines":"PRIVATE_SNIPPET"}}]}
        f, = parse_document(data)
        self.assertEqual(f.severity, "high")
        self.assertNotIn("PRIVATE_SNIPPET", f.message)

    def test_trivy_pass_and_secrets_ignored(self):
        data = {"SchemaVersion":2,"Results":[{"Target":"demo","Misconfigurations":[{"ID":"PASS","Status":"PASS"}],"Secrets":[{"Match":"NEVER_IMPORT"}]}]}
        self.assertEqual(parse_document(data), [])

    def test_trivy_identity_separates_versions(self):
        findings = load(ROOT / "examples/trivy.json")
        data = json.loads((ROOT/"examples/trivy.json").read_text())
        data["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1.0.1"
        new = parse_document(data)
        self.assertNotEqual(findings[0].identity, new[0].identity)
        self.assertEqual({f.status for f in compare(new, findings)}, {"new", "unchanged", "resolved"})

    def test_unknown_schema_rejects(self):
        for data in ({"results":[]},{"SchemaVersion":3,"Results":[]},{"version":"1","results":[{}]}):
            with self.assertRaises(InputError): parse_document(data)
