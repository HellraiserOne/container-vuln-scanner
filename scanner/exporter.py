"""Tiny Prometheus exporter that serves metrics derived from history.json.

Dependency-free (stdlib only) so it runs in a minimal, cheap container.
"""
from __future__ import annotations

import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import history

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def _esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render(data: dict) -> str:
    out = [
        "# HELP vuln_scanner_vulnerabilities Open (pending) vulnerabilities by severity",
        "# TYPE vuln_scanner_vulnerabilities gauge",
    ]
    for image, e in data["images"].items():
        sevs = list(e["current"].values())
        for s in SEVERITIES:
            out.append(
                f'vuln_scanner_vulnerabilities{{image="{_esc(image)}",severity="{s}"}} {sevs.count(s)}'
            )
    for name, key, kind, helptext in [
        ("vuln_scanner_found_total", "found_total", "counter", "Vulnerabilities detected (cumulative)"),
        ("vuln_scanner_resolved_total", "resolved_total", "counter", "Vulnerabilities resolved (cumulative)"),
        ("vuln_scanner_waived", "waived", "gauge", "Findings waived by approved exceptions"),
        ("vuln_scanner_last_scan_timestamp_seconds", "last_scan", "gauge", "Unix time of last scan"),
    ]:
        out += [f"# HELP {name} {helptext}", f"# TYPE {name} {kind}"]
        for image, e in data["images"].items():
            out.append(f'{name}{{image="{_esc(image)}"}} {e.get(key, 0)}')
    out += [
        "# HELP vuln_scanner_gate_passed 1 if the last scan passed the policy gate",
        "# TYPE vuln_scanner_gate_passed gauge",
    ]
    for image, e in data["images"].items():
        out.append(f'vuln_scanner_gate_passed{{image="{_esc(image)}"}} {1 if e.get("passed") else 0}')
    return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    history_file = "reports/history.json"

    def do_GET(self):  # noqa: N802
        if self.path != "/metrics":
            self.send_response(404)
            self.end_headers()
            return
        body = render(history.load(self.history_file)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep container logs quiet
        pass


def main() -> None:
    Handler.history_file = os.getenv("HISTORY_FILE", "reports/history.json")
    port = int(os.getenv("EXPORTER_PORT", "9102"))
    print(f"Serving metrics on :{port}/metrics from {Handler.history_file}")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
