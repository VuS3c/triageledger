"""Command line interface."""
import argparse
from pathlib import Path
import sys
from . import __version__
from .core import InputError, SEVERITIES, RANK, compare, load
from .render import export_report


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "ui":
        from .ui import main as ui_main
        return ui_main(argv[1:])
    parser = argparse.ArgumentParser(prog="triageledger", description="Merge, deduplicate and compare local security findings without uploading data.")
    parser.add_argument("inputs", nargs="+", metavar="INPUT", help="SARIF, TriageLedger, Semgrep, Bandit or Trivy JSON file(s)")
    parser.add_argument("--baseline", action="append", help="previous file; repeat to merge several files")
    parser.add_argument("--format", choices=("markdown", "html", "json", "csv", "pdf"), default="markdown")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to a file instead of stdout")
    parser.add_argument("--title", default="Security findings", help="report title (HTML/Markdown/PDF)")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 1 if an active finding reaches this severity")
    parser.add_argument("--new-only", action="store_true", help="with a baseline, report new findings only")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if args.new_only and not args.baseline:
        parser.error("--new-only requires --baseline")
    try:
        current = [finding for path in args.inputs for finding in load(path)]
        baseline = [finding for path in args.baseline for finding in load(path)] if args.baseline else None
        findings = compare(current, baseline)
        if args.new_only:
            findings = [f for f in findings if f.status == "new"]
        data = export_report(findings, args.format, args.title)
        if args.output:
            target = Path(args.output)
            if any(target.resolve() == Path(p).resolve() for p in args.inputs + (args.baseline or [])):
                raise InputError("output must not overwrite an input")
            target.write_bytes(data)
        else:
            sys.stdout.buffer.write(data) if args.format == "pdf" else sys.stdout.write(data.decode("utf-8"))
        if args.fail_on and any(f.status != "resolved" and RANK[f.severity] <= RANK[args.fail_on] for f in findings):
            return 1
        return 0
    except (InputError, OSError, UnicodeError) as exc:
        print(f"triageledger: {exc}", file=sys.stderr)
        return 2
