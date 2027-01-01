# TriageLedger

**A local-first CLI for turning security scanner output into actionable reports.**

Security teams and developers often receive repeated findings across scanners and CI runs. TriageLedger combines compatible reports, deduplicates repeat observations, and compares the current scan to a baseline. It exports a readable Markdown or standalone HTML report and a portable JSON report.

- **Local processing:** Python standard library only. No API keys, telemetry or network requests.
- **Interchange:** reads SARIF 2.1.0 and a small documented JSON format.
- **Triage:** deterministic deduplication, severity counts, new/unchanged/no-longer-present comparison.
- **CI-friendly:** configurable severity threshold and exit codes.
- **Portable:** self-contained HTML with escaped input, no scripts or remote assets.

Project status: **v0.1.0 – alpha**. This is a new project; compatibility and adoption are not yet established.

## Quick start

Requires Python 3.10 or later. No third-party runtime dependencies.

Clone your copy of the source repository, then from its root run:

```sh
python -m triageledger examples/current.sarif --baseline examples/baseline.json --format html -o report.html
```

Open `report.html` in a browser. With the bundled **synthetic** examples, you should see two active unique findings (three occurrences), one new finding, one unchanged finding and one finding absent from the current input.

Install the command locally if desired:

```sh
python -m pip install .
triageledger --help
```

On systems where `python` points to Python 2 or is unavailable, use `python3` instead.

## Usage

Merge outputs from compatible independent scans:

```sh
python -m triageledger scan-a.sarif scan-b.sarif --format markdown -o findings.md
```

Store a report to compare against a future run:

```sh
python -m triageledger scan-a.sarif --format json -o baseline.json
python -m triageledger next-scan.sarif --baseline baseline.json --format html -o diff.html
```

Create a CI check for **new** high/critical findings (requires a baseline):

```sh
python -m triageledger next-scan.sarif --baseline baseline.json --new-only --fail-on high --format markdown -o new-findings.md
```

`--fail-on high` fails for high or critical findings. Without `--new-only`, it checks all active findings. Reports are still written when the threshold is triggered. Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Success / threshold not reached |
| 1 | Severity threshold reached |
| 2 | Input, output or usage error |

Use repeated `--baseline` options to merge previous scan files. The default output format is Markdown; without `-o`, output goes to stdout. `--title` customizes Markdown/HTML titles.

## Input format

### SARIF 2.1.0

TriageLedger reads scanner name, rule identifier, message, severity, first physical location and partial fingerprints. A valid numeric `security-severity` property (result first, then rule metadata) maps to `critical` (9–10), `high` (7–8.9), `medium` (4–6.9), `low` (above 0, below 4) or `info` (0). Without a score, SARIF result/default-rule levels map from error/warning/note/none to high/medium/low/info. Missing levels default to warning as in SARIF. Unknown values stay `unknown`.

These are **triage categories**, not independently verified CVSS scores. The tool does not detect vulnerabilities itself.

### TriageLedger JSON

```json
{
  "schema": "triageledger/v1",
  "findings": [
    {
      "tool": "ExampleScanner",
      "rule": "EX001",
      "message": "Demonstration finding",
      "severity": "medium",
      "path": "src/example.py",
      "line": 12
    }
  ]
}
```

`tool`, `rule` and `message` are required strings. `severity` defaults to `unknown`; `path` and positive integer `line` are optional. When reading previous TriageLedger exports, `identity` and `occurrences` preserve identity and observation counts. Entries marked `resolved` are skipped on reimport. Supported severities are `critical`, `high`, `medium`, `low`, `info`, and `unknown`. Inputs must be UTF-8 (BOM accepted), up to 25 MiB each.

## Comparison semantics and limits

- Identity is a SHA-256 hash of scanner, rule, file and location/message; SARIF partial fingerprints are used instead of location/message when present alongside a file path. Reports from different scanner names are intentionally not merged. Scanner fingerprints can change and are not guaranteed unique.
- Repeated identical identities are counted, with their highest reported severity retained. If a finding has the same identity in current and baseline inputs, it is `unchanged` even if the severity changes.
- The `resolved` machine status means **no longer present in supplied current output**, not verified remediation. Changes in scanner configuration, file paths, rule IDs, scan coverage or message wording may change matching results. Compare like-for-like runs.
- The SARIF reader handles a useful subset, not the entire specification. In particular, it does not resolve artifact indexes/base URI IDs, inspect every secondary location, or implement all rule references or suppression semantics. Contributions and representative fixtures are welcome.
- No upload or redaction is performed. Scan results may contain private file paths, proprietary code, secrets or sensitive messages. Inspect outputs before sharing them and keep real customer reports out of public issues.

## Development

```sh
python -m unittest discover -s tests -v
python -m triageledger --version
```

The test suite uses only the Python standard library. GitHub Actions is configured to run it on multiple Python versions once the repository is published.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and fixture guidelines and [SECURITY.md](SECURITY.md) for reporting issues. The project is licensed under the [MIT License](LICENSE).
