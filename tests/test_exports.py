import csv
from dataclasses import replace
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from triageledger.core import compare, load, parse_document
from triageledger.render import export_report, render_csv

ROOT = Path(__file__).resolve().parents[1]

class ExportTests(unittest.TestCase):
    def test_csv_formula_guard_and_roundtrip(self):
        data = {"schema":"triageledger/v1","findings":[{"tool":"=FORMULA()","rule":"R1","message":" \t+FORMULA()","severity":"medium","path":"x,y.py","line":3}]}
        finding = replace(compare(parse_document(data))[0], message=" \t+FORMULA()")
        results = list(csv.DictReader(io.StringIO(render_csv([finding]))))
        self.assertEqual(results[0]["tool"], "'=FORMULA()")
        self.assertEqual(results[0]["message"], "' \t+FORMULA()")
        self.assertEqual(results[0]["path"], "x,y.py")

    def test_csv_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/"report.csv"
            p = subprocess.run([sys.executable,"-m","triageledger","examples/current.sarif","--format","csv","-o",str(out)],cwd=ROOT,capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn("status,severity,tool",out.read_text())

    @unittest.skipUnless(importlib.util.find_spec("reportlab"), "optional PDF dependency not installed")
    def test_pdf_export(self):
        findings = compare(load(ROOT/"examples/current.sarif"))
        data = export_report(findings, "pdf", "<Synthetic> report")
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))

    @unittest.skipUnless(importlib.util.find_spec("reportlab"), "optional PDF dependency not installed")
    def test_pdf_long_message(self):
        data = {"schema":"triageledger/v1","findings":[{"tool":"Tool","rule":"R","message":"Long synthetic line. "*4500,"severity":"medium"}]}
        output = export_report(compare(parse_document(data)),"pdf", "Long report")
        self.assertTrue(output.startswith(b"%PDF-"))
