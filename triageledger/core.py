"""Normalize SARIF and TriageLedger JSON, then deduplicate and compare findings."""
from dataclasses import dataclass, asdict, replace
from hashlib import sha256
import json
import math
from pathlib import Path
from typing import Iterable

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
RANK = {value: i for i, value in enumerate(SEVERITIES)}
LEVEL_MAP = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
MAX_INPUT_BYTES = 25 * 1024 * 1024

class InputError(ValueError):
    """A readable input or schema error."""

@dataclass(frozen=True)
class Finding:
    tool: str
    rule: str
    message: str
    severity: str
    path: str = ""
    line: int | None = None
    identity: str = ""
    status: str = "current"
    occurrences: int = 1

    def to_dict(self) -> dict:
        return asdict(self)


def _obj(value, context: str) -> dict:
    if not isinstance(value, dict):
        raise InputError(f"{context} must be an object")
    return value


def _array(value, context: str) -> list:
    if not isinstance(value, list):
        raise InputError(f"{context} must be an array")
    return value


def _string(value, context: str, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise InputError(f"{context} must be a string")
    return value.strip() or default


def _line(value, context: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value <= 0:
        raise InputError(f"{context} must be a positive integer")
    return value


def _score_severity(value) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    if not math.isfinite(score) or not 0 <= score <= 10:
        return None
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _identity(tool: str, rule: str, path: str, line: int | None, message: str, fingerprint: str = "") -> str:
    # Fingerprints from a scanner are scoped by its tool, rule and file.
    # Without one, use location and message to avoid merging unrelated results.
    parts = [tool.casefold(), rule, path]
    parts.extend(["fingerprint", fingerprint] if fingerprint else ["location", line, message])
    return sha256(json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _finding(tool: str, rule: str, message: str, severity: str, path: str = "", line: int | None = None, fingerprint: str = "", identity: str = "") -> Finding:
    path = path.replace("\\", "/")
    if severity not in SEVERITIES:
        raise InputError(f"unsupported severity {severity!r}; use {', '.join(SEVERITIES)}")
    return Finding(tool, rule, message, severity, path, line, identity or _identity(tool, rule, path, line, message, fingerprint))


def parse_sarif(data: dict) -> list[Finding]:
    if data.get("version") != "2.1.0":
        raise InputError("only SARIF version 2.1.0 is supported")
    output = []
    for ri, raw_run in enumerate(_array(data.get("runs"), "runs")):
        context = f"runs[{ri}]"
        run = _obj(raw_run, context)
        tool = _obj(run.get("tool", {}), context + ".tool")
        driver = _obj(tool.get("driver", {}), context + ".tool.driver")
        tool_name = _string(driver.get("name"), context + ".tool.driver.name", "unknown-tool")
        rules = {}
        for index, raw_rule in enumerate(_array(driver.get("rules", []), context + ".tool.driver.rules")):
            rule = _obj(raw_rule, f"{context}.tool.driver.rules[{index}]")
            rule_id = _string(rule.get("id"), "rule.id")
            if rule_id:
                rules[rule_id] = rule
        for i, raw_result in enumerate(_array(run.get("results", []), context + ".results")):
            c = f"{context}.results[{i}]"
            result = _obj(raw_result, c)
            rule_id = _string(result.get("ruleId"), c + ".ruleId", "unknown-rule")
            rule = rules.get(rule_id, {})
            if rule_id == "unknown-rule" and "ruleIndex" in result:
                idx = result["ruleIndex"]
                indexed = driver.get("rules", [])
                if type(idx) is int and 0 <= idx < len(indexed):
                    rule = _obj(indexed[idx], "indexed rule")
                    rule_id = _string(rule.get("id"), "rule.id", "unknown-rule")
            message = _obj(result.get("message", {}), c + ".message")
            msg = _string(message.get("text", message.get("markdown")), c + ".message.text", "No message provided")
            props = _obj(result.get("properties", {}), c + ".properties")
            rule_props = _obj(rule.get("properties", {}), c + ".rule.properties")
            severity = _score_severity(props.get("security-severity")) or _score_severity(rule_props.get("security-severity"))
            if severity is None:
                default_config = _obj(rule.get("defaultConfiguration", {}), c + ".rule.defaultConfiguration")
                level = _string(result.get("level", default_config.get("level")), c + ".level", "warning")
                severity = LEVEL_MAP.get(level, "unknown")
            path, line = "", None
            locations = _array(result.get("locations", []), c + ".locations")
            if locations:
                loc = _obj(locations[0], c + ".locations[0]")
                phys = _obj(loc.get("physicalLocation", {}), c + ".physicalLocation")
                artifact = _obj(phys.get("artifactLocation", {}), c + ".artifactLocation")
                path = _string(artifact.get("uri"), c + ".artifactLocation.uri")
                region = _obj(phys.get("region", {}), c + ".region")
                line = _line(region.get("startLine"), c + ".region.startLine")
            fp = _obj(result.get("partialFingerprints", {}), c + ".partialFingerprints")
            # A deterministic representation survives reordered fingerprint keys.
            fingerprint = json.dumps(fp, sort_keys=True, ensure_ascii=True) if fp and path else ""
            output.append(_finding(tool_name, rule_id, msg, severity, path, line, fingerprint))
    return output


def parse_generic(data: dict) -> list[Finding]:
    if data.get("schema") != "triageledger/v1":
        raise InputError("expected 'schema': 'triageledger/v1' or SARIF 2.1.0")
    output = []
    for i, item in enumerate(_array(data.get("findings"), "findings")):
        c = f"findings[{i}]"
        obj = _obj(item, c)
        if obj.get("status") == "resolved":
            continue  # A report can itself be fed in as a baseline.
        tool = _string(obj.get("tool"), c + ".tool")
        rule = _string(obj.get("rule"), c + ".rule")
        message = _string(obj.get("message"), c + ".message")
        if not all((tool, rule, message)):
            raise InputError(c + " requires non-empty tool, rule and message")
        severity = _string(obj.get("severity"), c + ".severity", "unknown").lower()
        path = _string(obj.get("path"), c + ".path")
        line = _line(obj.get("line"), c + ".line")
        ident = _string(obj.get("identity"), c + ".identity")
        if ident and (len(ident) != 64 or any(ch not in "0123456789abcdef" for ch in ident)):
            raise InputError(c + ".identity must be a lowercase SHA-256 hex string")
        count = obj.get("occurrences", 1)
        if type(count) is not int or count < 1:
            raise InputError(c + ".occurrences must be a positive integer")
        output.append(replace(_finding(tool, rule, message, severity, path, line, identity=ident), occurrences=count))
    return output


def parse_document(data: dict) -> list[Finding]:
    """Dispatch known report formats; unknown JSON must not look like an empty scan."""
    from .adapters import parse_bandit, parse_semgrep, parse_trivy
    data = _obj(data, "input")
    if "runs" in data or data.get("version") == "2.1.0":
        return parse_sarif(data)
    if data.get("schema") == "triageledger/v1":
        return parse_generic(data)
    if "SchemaVersion" in data and ("Results" in data or "ArtifactName" in data):
        return parse_trivy(data)
    if "results" in data:
        results = _array(data["results"], "results")
        first = results[0] if results and isinstance(results[0], dict) else {}
        if "metrics" in data or "test_id" in first:
            return parse_bandit(data)
        if "version" in data or "check_id" in first:
            return parse_semgrep(data)
    raise InputError("unrecognized report: expected SARIF 2.1.0, TriageLedger v1, Semgrep, Bandit or Trivy JSON")


def load_bytes(raw: bytes, label: str = "input") -> list[Finding]:
    try:
        if len(raw) > MAX_INPUT_BYTES:
            raise InputError(f"input exceeds the {MAX_INPUT_BYTES // 1024 // 1024} MiB size limit")
        return parse_document(json.loads(raw.decode("utf-8-sig")))
    except (UnicodeError, json.JSONDecodeError, InputError, RecursionError) as exc:
        raise InputError(f"{label}: {exc}") from exc


def load(path: str | Path) -> list[Finding]:
    source = Path(path)
    try:
        with source.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise InputError(f"{source}: {exc}") from exc
    return load_bytes(raw, str(source))


def deduplicate(findings: Iterable[Finding]) -> dict[str, Finding]:
    unique: dict[str, Finding] = {}
    for item in findings:
        prior = unique.get(item.identity)
        if prior is None:
            unique[item.identity] = item
        else:
            # Highest observed severity wins; stable detail selection on ties.
            best = min((item, prior), key=lambda f: (RANK[f.severity], f.message, f.path, f.line or 0, f.tool, f.rule))
            unique[item.identity] = replace(best, occurrences=prior.occurrences + item.occurrences)
    return unique


def compare(current: Iterable[Finding], baseline: Iterable[Finding] | None = None) -> list[Finding]:
    now = deduplicate(current)
    if baseline is None:
        result = [replace(f, status="current") for f in now.values()]
    else:
        before = deduplicate(baseline)
        result = [replace(f, status="unchanged" if key in before else "new") for key, f in now.items()]
        result.extend(replace(f, status="resolved") for key, f in before.items() if key not in now)
    return sorted(result, key=lambda f: (f.status == "resolved", RANK[f.severity], f.tool.casefold(), f.rule, f.path, f.line or 0, f.identity))


def summary(findings: list[Finding]) -> dict:
    active = [f for f in findings if f.status != "resolved"]
    return {"active": len(active), "occurrences": sum(f.occurrences for f in active),
            "severity": {severity: sum(f.severity == severity for f in active) for severity in SEVERITIES},
            "status": {status: sum(f.status == status for f in findings) for status in ("current", "new", "unchanged", "resolved")}}
