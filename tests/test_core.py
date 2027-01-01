import json
from pathlib import Path
import tempfile
import unittest
from triageledger.core import InputError, compare, deduplicate, load, parse_generic, parse_sarif, summary
from triageledger.render import render_html, render_json, render_markdown

ROOT = Path(__file__).resolve().parents[1]


def generic(**changes):
    item = dict(tool="Tool", rule="R1", message="Example finding", severity="medium", path="src/demo.py", line=2)
    item.update(changes)
    return {"schema": "triageledger/v1", "findings": [item]}


class CoreTests(unittest.TestCase):
    def test_examples(self):
        out = compare(load(ROOT / "examples/current.sarif"), load(ROOT / "examples/baseline.json"))
        stats = summary(out)
        self.assertEqual(stats["active"], 2)
        self.assertEqual(stats["occurrences"], 3)
        self.assertEqual(stats["status"], {"current": 0, "new": 1, "unchanged": 1, "resolved": 1})
        self.assertEqual(stats["severity"]["high"], 1)

    def test_duplicate_highest_severity(self):
        observations = parse_generic(generic()) + parse_generic(generic(severity="critical"))
        unique = list(deduplicate(observations).values())
        self.assertEqual(len(unique), 1)
        self.assertEqual(unique[0].occurrences, 2)
        self.assertEqual(unique[0].severity, "critical")

    def test_distinct_rule_or_tool_or_message(self):
        findings = sum((parse_generic(generic(**change)) for change in ({}, {"rule": "R2"}, {"tool": "Other"}, {"message": "Different"})), [])
        self.assertEqual(len(deduplicate(findings)), 4)

    def test_paths_normalized(self):
        self.assertEqual(parse_generic(generic(path="src\\demo.py"))[0].identity, parse_generic(generic())[0].identity)

    def test_sarif_issue_fingerprint_survives_line_change(self):
        def scan(line):
            return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "X"}}, "results": [{"ruleId": "R", "message": {"text": "Issue"}, "partialFingerprints": {"test/v1": "abc"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file.py"}, "region": {"startLine": line}}}]}]}]}
        self.assertEqual(compare(parse_sarif(scan(3)), parse_sarif(scan(2)))[0].status, "unchanged")

    def test_rule_index_and_level(self):
        data = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "X", "rules": [{"id": "R", "defaultConfiguration": {"level": "note"}}]}}, "results": [{"ruleIndex": 0, "message": {"text": "Issue"}}]}]}
        result = parse_sarif(data)[0]
        self.assertEqual((result.rule, result.severity), ("R", "low"))

    def test_json_round_trip_skips_resolved(self):
        current = parse_generic(generic())
        before = parse_generic(generic(rule="R2"))
        report = compare(current, before)
        reloaded = parse_generic(json.loads(render_json(report)))
        self.assertEqual([f.identity for f in reloaded], [current[0].identity])

    def test_invalid_generic(self):
        for change in ({"severity": "severe"}, {"line": 0}, {"line": True}, {"tool": ""}, {"identity": "bad"}, {"occurrences": 0}):
            with self.subTest(change=change), self.assertRaises(InputError):
                parse_generic(generic(**change))

    def test_invalid_sarif_version(self):
        with self.assertRaises(InputError):
            parse_sarif({"version": "2.0.0", "runs": []})

    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "bad.json"
            file.write_text("{ broken", encoding="utf-8")
            with self.assertRaises(InputError):
                load(file)

    def test_html_escapes_untrusted_input(self):
        report = render_html(compare(parse_generic(generic(message='<script>alert(1)</script>', path='"bad"'))), "<unsafe>")
        self.assertNotIn("<script>", report)
        self.assertNotIn("<unsafe>", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("Content-Security-Policy", report)

    def test_markdown_escapes_table_and_html(self):
        report = render_markdown(compare(parse_generic(generic(message='a|b\n<script>'))))
        self.assertIn(r"a\|b &lt;script&gt;", report)

    def test_empty(self):
        self.assertEqual(summary(compare([]))["active"], 0)
        self.assertIn("No findings", render_html([]))

if __name__ == "__main__":
    unittest.main()
