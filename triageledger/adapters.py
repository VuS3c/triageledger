"""Native scanner JSON adapters. These parsers never run a scanner or read source files."""
from .core import Finding, _array, _finding, _line, _obj, _string, SEVERITIES, InputError


def _severity(value, mapping=None):
    severity = _string(value, "severity", "unknown").lower()
    return (mapping or {}).get(severity, severity if severity in SEVERITIES else "unknown")


def _optional_array(value, context):
    return [] if value is None else _array(value, context)


def parse_semgrep(data: dict) -> list[Finding]:
    findings = []
    for i, raw in enumerate(_array(data.get("results"), "results")):
        c = f"results[{i}]"
        item = _obj(raw, c)
        extra = _obj(item.get("extra", {}), c + ".extra")
        if extra.get("is_ignored") is True:
            continue
        rule = _string(item.get("check_id"), c + ".check_id")
        if not rule:
            raise InputError(c + ".check_id is required")
        path = _string(item.get("path"), c + ".path")
        start = _obj(item.get("start", {}), c + ".start")
        line = _line(start.get("line"), c + ".start.line")
        message = _string(extra.get("message"), c + ".extra.message", "No message provided")
        severity = _severity(extra.get("severity"), {"error": "high", "warning": "medium", "info": "low", "inventory": "unknown", "experiment": "unknown"})
        # Do not import source snippets, metavariables, dataflow traces, or ignored matches.
        findings.append(_finding("Semgrep", rule, message, severity, path, line))
    return findings


def parse_bandit(data: dict) -> list[Finding]:
    findings = []
    for i, raw in enumerate(_array(data.get("results"), "results")):
        c = f"results[{i}]"
        item = _obj(raw, c)
        rule = _string(item.get("test_id"), c + ".test_id")
        if not rule:
            raise InputError(c + ".test_id is required")
        message = _string(item.get("issue_text"), c + ".issue_text", "No message provided")
        confidence = _string(item.get("issue_confidence"), c + ".issue_confidence")
        if confidence:
            message += f" (Scanner confidence: {confidence})"
        findings.append(_finding("Bandit", rule, message, _severity(item.get("issue_severity")),
            _string(item.get("filename"), c + ".filename"), _line(item.get("line_number"), c + ".line_number")))
    return findings


def parse_trivy(data: dict) -> list[Finding]:
    if data.get("SchemaVersion") != 2:
        raise InputError("Trivy JSON SchemaVersion 2 is supported")
    findings = []
    for i, raw in enumerate(_optional_array(data.get("Results"), "Results")):
        c = f"Results[{i}]"
        item = _obj(raw, c)
        target = _string(item.get("Target"), c + ".Target", "unknown-target")
        for j, raw_vuln in enumerate(_optional_array(item.get("Vulnerabilities"), c + ".Vulnerabilities")):
            v = _obj(raw_vuln, f"{c}.Vulnerabilities[{j}]")
            rule = _string(v.get("VulnerabilityID"), "VulnerabilityID")
            package = _string(v.get("PkgName"), "PkgName")
            installed = _string(v.get("InstalledVersion"), "InstalledVersion")
            if not rule or not package or not installed:
                raise InputError(f"{c}.Vulnerabilities[{j}] requires VulnerabilityID, PkgName and InstalledVersion")
            package_path = _string(v.get("PkgPath"), "PkgPath")
            location = target + (f" / {package_path}" if package_path else "")
            fix = _string(v.get("FixedVersion"), "FixedVersion")
            title = _string(v.get("Title"), "Title", rule)
            description = _string(v.get("Description"), "Description")
            message = f"{title}\nPackage: {package} {installed}\nFixed version: {fix or 'Not reported by scanner'}"
            if description:
                message += "\n" + description
            findings.append(_finding("Trivy", rule, message, _severity(v.get("Severity")), location,
                fingerprint=f"package:{package}@{installed}"))
        for j, raw_mis in enumerate(_optional_array(item.get("Misconfigurations"), c + ".Misconfigurations")):
            m = _obj(raw_mis, f"{c}.Misconfigurations[{j}]")
            if _string(m.get("Status"), "Status", "FAIL").upper() != "FAIL":
                continue
            rule = _string(m.get("ID"), "ID")
            if not rule:
                raise InputError(f"{c}.Misconfigurations[{j}].ID is required")
            title = _string(m.get("Title"), "Title", rule)
            detail = _string(m.get("Message"), "Message")
            resolution = _string(m.get("Resolution"), "Resolution")
            message = "\n".join(part for part in (title, detail, f"Scanner remediation: {resolution}" if resolution else "") if part)
            cause = _obj(m.get("CauseMetadata") or {}, "CauseMetadata")
            raw_line = cause.get("StartLine")
            line = _line(raw_line if raw_line != 0 else None, "StartLine")
            findings.append(_finding("Trivy", rule, message, _severity(m.get("Severity")), target, line))
        # Secrets, license and crypto findings are deliberately not imported.
    return findings
