"""Loopback-only web dashboard. Report files are processed in memory."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
import sys
import webbrowser
from .core import InputError, compare, load_bytes
from .render import export_report

MAX_REQUEST_BYTES = 60 * 1024 * 1024
MAX_FILES = 20
FORMATS = {"json": ("application/json", "json"), "markdown": ("text/markdown; charset=utf-8", "md"),
           "html": ("text/html; charset=utf-8", "html"), "csv": ("text/csv; charset=utf-8", "csv"), "pdf": ("application/pdf", "pdf")}
CSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"


def build_report(payload: dict, *, allow_selection: bool = False):
    if not isinstance(payload, dict):
        raise InputError("request must be an object")
    current = payload.get("current", [])
    baseline = payload.get("baseline", [])
    if not isinstance(current, list) or not isinstance(baseline, list):
        raise InputError("current and baseline must be arrays")
    if not current:
        raise InputError("choose at least one current report")
    if len(current) + len(baseline) > MAX_FILES:
        raise InputError(f"choose at most {MAX_FILES} files")
    def read_group(group):
        result = []
        for i, item in enumerate(group):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not isinstance(item.get("text"), str):
                raise InputError(f"invalid file entry {i+1}")
            # Filename is only an error label, never a filesystem path.
            label = item["name"][:200]
            result.extend(load_bytes(item["text"].encode("utf-8"), label))
        return result
    title = payload.get("title", "Security findings")
    if not isinstance(title, str) or len(title) > 200:
        raise InputError("report title must be a string of at most 200 characters")
    findings = compare(read_group(current), read_group(baseline) if baseline else None)
    if allow_selection and "selection" in payload:
        selection = payload["selection"]
        if not isinstance(selection, list) or any(not isinstance(v, str) or len(v) != 64 for v in selection):
            raise InputError("invalid selected finding identities")
        ids = set(selection)
        findings = [f for f in findings if f.identity in ids]
    return findings, title.strip() or "Security findings"


class DashboardHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def log_message(self, *_):
        pass  # Avoid including potentially private filenames or findings in logs.

    def _send(self, status, content, content_type, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(content)

    def _error(self, status, message):
        self._send(status, json.dumps({"error": message}).encode(), "application/json")

    def _host_ok(self):
        # Exact host check protects the loopback service against DNS rebinding.
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_GET(self):
        if not self._host_ok():
            return self._error(403, "invalid host")
        static = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8")}
        if self.path not in static:
            return self._error(404, "not found")
        name, kind = static[self.path]
        self._send(200, files("triageledger").joinpath("static", name).read_bytes(), kind)

    def do_POST(self):
        origin = f"http://127.0.0.1:{self.server.server_port}"
        # The dashboard is the only allowed browser origin. Cross-site forms cannot post reports.
        if not self._host_ok() or self.headers.get("Origin") != origin:
            return self._error(403, "invalid origin or host")
        if self.path not in ("/api/report", "/api/export"):
            return self._error(404, "not found")
        if self.headers.get_content_type() != "application/json":
            return self._error(415, "application/json is required")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not (0 < length <= MAX_REQUEST_BYTES):
                return self._error(413, "request must be between 1 byte and 60 MiB")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise InputError("incomplete request")
            payload = json.loads(raw.decode("utf-8"))
            findings, title = build_report(payload, allow_selection=self.path == "/api/export")
            fmt = payload.get("format", "json") if self.path == "/api/export" else "json"
            if not isinstance(fmt, str) or fmt not in FORMATS:
                raise InputError("unsupported output format")
            kind, ext = FORMATS[fmt]
            body = export_report(findings, fmt, title)
        except (InputError, UnicodeError, ValueError, RecursionError) as exc:
            return self._error(400, str(exc))
        self._send(200, body, kind, f"triageledger-report.{ext}" if self.path == "/api/export" else None)


def make_server(port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)


def main(argv=None):
    p = argparse.ArgumentParser(prog="triageledger ui", description="Start a private loopback-only dashboard.")
    p.add_argument("--port", type=int, default=8765, help="local port (0 selects a free port)")
    p.add_argument("--open", action="store_true", help="open in your default browser")
    args = p.parse_args(argv)
    if not 0 <= args.port <= 65535:
        p.error("port must be between 0 and 65535")
    try:
        with make_server(args.port) as server:
            url = f"http://127.0.0.1:{server.server_port}/"
            print(f"TriageLedger dashboard: {url}\nPress Ctrl+C to stop.", flush=True)
            if args.open:
                webbrowser.open(url)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print(f"triageledger ui: {exc}", file=sys.stderr)
        return 2
    return 0
