from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "triageledger", *args], cwd=ROOT, text=True, capture_output=True)

    def test_fail_on_writes_report(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.html"
            p = self.run_cli("examples/current.sarif", "--format", "html", "-o", str(out), "--fail-on", "high")
            self.assertEqual(p.returncode, 1, p.stderr)
            self.assertIn("TriageLedger", out.read_text(encoding="utf-8"))

    def test_new_only(self):
        p = self.run_cli("examples/current.sarif", "--baseline", "examples/baseline.json", "--new-only", "--fail-on", "high", "--format", "json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('"status": "new"', p.stdout)
        self.assertNotIn('"status": "unchanged"', p.stdout)

    def test_no_baseline(self):
        self.assertEqual(self.run_cli("examples/current.sarif", "--new-only").returncode, 2)

    def test_output_same_as_input(self):
        p = self.run_cli("examples/current.sarif", "-o", "examples/current.sarif")
        self.assertEqual(p.returncode, 2)
        self.assertIn("must not overwrite", p.stderr)

    def test_missing_file(self):
        p = self.run_cli("not-existing.sarif")
        self.assertEqual(p.returncode, 2)
        self.assertIn("not-existing.sarif", p.stderr)

if __name__ == "__main__":
    unittest.main()
