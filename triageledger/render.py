"""Pure renderers: local HTML, Markdown and reusable JSON."""
import html
import json
import re
from .core import Finding, SEVERITIES, summary


def render_json(findings: list[Finding]) -> str:
    return json.dumps({"schema": "triageledger/v1", "summary": summary(findings), "findings": [f.to_dict() for f in findings]}, indent=2, ensure_ascii=True) + "\n"


def _where(f: Finding) -> str:
    return (f.path + (f":{f.line}" if f.line else "")) if f.path else "—"


def _md(value) -> str:
    text = html.escape(str(value), quote=False).replace("\n", " ").replace("\r", " ")
    return re.sub(r"([\\`*_{}\[\]()#+.!|~-])", r"\\\1", text)


def render_markdown(findings: list[Finding], title: str = "Security findings") -> str:
    stats = summary(findings)
    out = [f"# {_md(title)}", "", f"**{stats['active']} active findings · {stats['occurrences']} occurrences · {stats['status']['resolved']} no longer present**", "", "## Active severity", "", "| Severity | Count |", "| --- | ---: |"]
    out += [f"| {s.title()} | {stats['severity'][s]} |" for s in SEVERITIES]
    out += ["", "## Findings", "", "| Status | Severity | Tool / Rule | Location | Message | Count |", "| --- | --- | --- | --- | --- | ---: |"]
    out += ["| " + " | ".join(map(_md, (f.status, f.severity, f"{f.tool} / {f.rule}", _where(f), f.message, f.occurrences))) + " |" for f in findings]
    if not findings:
        out.append("| — | — | — | — | No findings | 0 |")
    out += ["", "*No longer present means absent from the supplied current input; it is not proof of remediation.*", ""]
    return "\n".join(out)


def render_html(findings: list[Finding], title: str = "Security findings") -> str:
    e = lambda v: html.escape(str(v), quote=True)
    stats = summary(findings)
    colors = {"critical": "#9b1c31", "high": "#b45309", "medium": "#856404", "low": "#1d4ed8", "info": "#047857", "unknown": "#475569"}
    metrics = "".join(f'<div class="metric" style="--accent:{colors[s]}"><span>{s.title()}</span><strong>{stats["severity"][s]}</strong></div>' for s in SEVERITIES)
    rows = "".join(f'<tr><td>{e(f.status)}</td><td><span class="severity" style="--accent:{colors[f.severity]}">{e(f.severity)}</span></td><td><strong>{e(f.tool)}</strong><br>{e(f.rule)}</td><td class="location">{e(_where(f))}</td><td>{e(f.message)}</td><td>{f.occurrences}</td></tr>' for f in findings)
    if not rows:
        rows = '<tr><td colspan="6">No findings.</td></tr>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{e(title)} — TriageLedger</title><style>
:root{{color-scheme:light;font:15px/1.55 system-ui,sans-serif;color:#172033;background:#f5f7fb}}*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:1200px;margin:auto;padding:clamp(20px,4vw,52px)}}header{{border-bottom:1px solid #dce1ea;padding-bottom:22px}}.brand{{color:#335984;font-size:.85rem;font-weight:700;letter-spacing:.10em;text-transform:uppercase}}h1{{font-size:clamp(2rem,4vw,3rem);line-height:1.12;margin:8px 0}}p{{color:#475569;margin:8px 0}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:10px;margin:24px 0}}.metric{{background:#fff;border:1px solid #dce1ea;border-top:4px solid var(--accent);border-radius:10px;padding:14px}}.metric span{{display:block;color:#475569}}.metric strong{{font-size:1.7rem}}.table-wrap{{overflow:auto;border:1px solid #dce1ea;border-radius:10px;background:white}}table{{border-collapse:collapse;width:100%;min-width:760px}}th,td{{text-align:left;padding:12px;vertical-align:top;border-bottom:1px solid #e5e9f0;overflow-wrap:anywhere}}th{{background:#e9eef7;color:#334155;font-size:.88rem}}td{{max-width:360px}}tr:last-child td{{border-bottom:0}}.severity{{font-weight:700;color:var(--accent)}}.location{{font:13px/1.55 ui-monospace,monospace}}footer{{margin-top:24px;color:#64748b;font-size:.85rem}}@media print{{:root{{background:#fff}}main{{padding:0}}.table-wrap{{overflow:visible}}table{{min-width:0}}tr{{break-inside:avoid}}}}
</style></head><body><main><header><div class="brand">TriageLedger / local report</div><h1>{e(title)}</h1><p>{stats['active']} active findings · {stats['occurrences']} occurrences · {stats['status']['resolved']} no longer present</p></header><section aria-label="Active severity" class="metrics">{metrics}</section><h2>Findings</h2><div class="table-wrap"><table><thead><tr><th>Status</th><th>Severity</th><th>Tool / Rule</th><th>Location</th><th>Message</th><th>Count</th></tr></thead><tbody>{rows}</tbody></table></div><footer>No longer present means absent from the supplied current input; it is not proof of remediation. Review sensitive content before sharing this report.</footer></main></body></html>\n"""


def render_csv(findings: list[Finding]) -> str:
    """UTF-8 CSV, protecting against spreadsheet formula interpretation."""
    import csv
    import io
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(("status", "severity", "tool", "rule", "path", "line", "message", "occurrences", "identity"))
    def safe(value):
        text = "" if value is None else str(value)
        # Check after leading whitespace and controls, without removing source data.
        if text.lstrip(" \t\r\n\v\f\ufeff").startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
            return "'" + text
        return text
    for f in findings:
        writer.writerow([safe(v) for v in (f.status, f.severity, f.tool, f.rule, f.path, f.line, f.message, f.occurrences, f.identity)])
    return buffer.getvalue()


def export_report(findings: list[Finding], fmt: str, title: str = "Security findings") -> bytes:
    """Shared export for CLI and local interface."""
    if fmt == "pdf":
        from .pdf import render_pdf
        return render_pdf(findings, title)
    renderers = {"markdown": lambda: render_markdown(findings, title), "html": lambda: render_html(findings, title),
                 "json": lambda: render_json(findings), "csv": lambda: render_csv(findings)}
    if fmt not in renderers:
        from .core import InputError
        raise InputError(f"unsupported report format: {fmt}")
    return renderers[fmt]().encode("utf-8")
