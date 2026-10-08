"""Report generation: JSON (machine readable) and HTML (human readable)."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
from pathlib import Path

from .policy import rank


def _slug(image: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", image)


def write_reports(result: dict, out_dir: str) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = out / f"{_slug(result['image'])}_{stamp}"

    json_path = base.with_suffix(".json")
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    html_path = base.with_suffix(".html")
    html_path.write_text(render_html(result, stamp), encoding="utf-8")
    return {"json": str(json_path), "html": str(html_path)}


def render_html(result: dict, stamp: str) -> str:
    e = html.escape
    status = "PASSED" if result["passed"] else "FAILED"
    color = "#1a7f37" if result["passed"] else "#cf222e"
    rows = sorted(result["active"], key=lambda v: -rank(v["severity"]))
    body = "".join(
        f"<tr><td>{e(v['severity'])}</td><td>{e(v['id'])}</td><td>{e(v['pkg'])}</td>"
        f"<td>{e(v['installed'])}</td><td>{e(v['fixed'] or '-')}</td><td>{e(v['title'])}</td></tr>"
        for v in rows
    )
    waived = "".join(
        f"<tr><td>{e(v['id'])}</td><td>{e(v['pkg'])}</td><td>{e(v['waiver_reason'])}</td></tr>"
        for v in result["waived"]
    )
    counts = " &middot; ".join(f"{k}: {v}" for k, v in result["counts"].items() if k != "UNKNOWN")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Scan report - {e(result['image'])}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ddd;padding:6px;font-size:14px;text-align:left}}th{{background:#f4f4f4}}</style></head><body>
<h1>Vulnerability report</h1>
<p><b>Image:</b> {e(result['image'])}<br><b>Scanned:</b> {e(stamp)}<br>
<b>Threshold:</b> {e(result['threshold'])}<br>
<b>Result:</b> <span style="color:{color};font-weight:bold">{status}</span><br>{counts}</p>
<h2>Findings ({len(rows)})</h2>
<table><tr><th>Severity</th><th>CVE</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Title</th></tr>{body}</table>
<h2>Waived by approved exception ({len(result['waived'])})</h2>
<table><tr><th>CVE</th><th>Package</th><th>Reason</th></tr>{waived}</table>
</body></html>"""
