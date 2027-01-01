# Import compatibility

TriageLedger consumes reports produced by other tools; it does not run vulnerability scans, inspect source files, send queries, or verify that a vulnerability is exploitable.

| Input | Imported | Not imported / limitations |
| --- | --- | --- |
| SARIF 2.1.0 | driver, rule, level, message, first physical location, partial fingerprints and numeric security severity | secondary locations, full rule references, suppression and path-resolution semantics |
| Semgrep JSON (Code) | rule ID, path, line, message, severity | ignored matches, code snippets, metavariables and dataflow traces |
| Bandit JSON | test ID, filename, line, issue message, severity, reported confidence | source snippet and additional metadata |
| Trivy JSON (schema 2) | package vulnerability IDs, versions, scanner-reported severity/fix, failed misconfigurations and remediation | secrets, licenses, crypto, pass/exception entries, SBOM metadata |
| TriageLedger v1 | normalized findings and stable identities | resolved records skipped on reimport |

Native scanner severity mappings are intentionally simple: Semgrep error/warning/info becomes high/medium/low; recognized critical/high/medium/low categories are kept. Bandit and Trivy known severities are preserved. Unknown values stay unknown. These categories are not a substitute for independent risk assessment.

For native Trivy package findings, identity includes target/package path, package name and installed version; changing a package version may produce a different identity even if a vulnerability ID persists. This is deliberate to distinguish multiple installed versions. For Semgrep and Bandit, identity uses the first location and message. Scan configurations, ignored rules, missing files and scanner errors can all affect the result; check scanner logs and coverage before comparing.

Format references: [Semgrep JSON fields](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif), [Bandit JSON formatter](https://bandit.readthedocs.io/en/latest/formatters/json.html), [Trivy reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/). The fixtures in `examples/` are original synthetic data for deterministic tests; they do not represent real vulnerabilities.
