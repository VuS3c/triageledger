"""Command line interface."""
import argparse
from pathlib import Path
import sys
from . import __version__
from .core import InputError, SEVERITIES, RANK, compare, load
from .render import render_html, render_markdown, render_json


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="triageledger", description="Merge, deduplicate and compare local security findings without uploading data.")
    parser.add_argument("inputs", nargs="+", metavar="INPUT", help="SARIF 2.1.0 or TriageLedger JSON file(s)")
    parser.add_argument("--baseline", action="append", help="previous file; repeat to merge several files")
    parser.add_argument("--format", choices=("markdown", "html", "json"), default="markdown")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to a file instead of stdout")
    parser.add_argument("--title", default="Security findings", help="report title (HTML/Markdown)")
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
        text = {"markdown": lambda: render_markdown(findings, args.title), "html": lambda: render_html(findings, args.title), "json": lambda: render_json(findings)}[args.format]()
        if args.output:
            target = Path(args.output)
            if any(target.resolve() == Path(p).resolve() for p in args.inputs + (args.baseline or [])):
                raise InputError("output must not overwrite an input")
            target.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        if args.fail_on and any(f.status != "resolved" and RANK[f.severity] <= RANK[args.fail_on] for f in findings):
            return 1
        return 0
    except (InputError, OSError, UnicodeError) as exc:
        print(f"triageledger: {exc}", file=sys.stderr)
        return 2
