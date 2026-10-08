import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner import digest, exporter, history, policy, report, trivy_runner  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "sample_trivy.json"


def vulns():
    return trivy_runner.normalize(json.loads(FIXTURE.read_text()))


def test_normalize_handles_targets_without_vulns():
    v = vulns()
    assert len(v) == 4
    assert v[0]["severity"] == "CRITICAL" and v[0]["fixed"] == "3.0.2"


def test_threshold_fails_on_high():
    r = policy.evaluate("demo:latest", vulns(), "HIGH")
    assert not r["passed"]
    assert {x["id"] for x in r["failing"]} == {"CVE-2024-0001", "CVE-2024-0002"}


def test_threshold_critical_only():
    r = policy.evaluate("demo:latest", vulns(), "CRITICAL")
    assert [x["id"] for x in r["failing"]] == ["CVE-2024-0001"]


def test_all_waived_passes():
    exc = [
        {"id": "CVE-2024-0001", "reason": "n/a", "expires": "2030-01-01"},
        {"id": "CVE-2024-0002", "reason": "n/a", "images": ["demo:*"]},
    ]
    r = policy.evaluate("demo:latest", vulns(), "HIGH", exc, today=dt.date(2026, 10, 5))
    assert r["passed"] and len(r["waived"]) == 2


def test_expired_exception_ignored():
    exc = [{"id": "CVE-2024-0001", "reason": "x", "expires": "2020-01-01"}]
    r = policy.evaluate("demo:latest", vulns(), "CRITICAL", exc, today=dt.date(2026, 10, 5))
    assert not r["passed"]


def test_exception_image_scope():
    exc = [{"id": "CVE-2024-0001", "reason": "x", "images": ["other:*"]}]
    r = policy.evaluate("demo:latest", vulns(), "CRITICAL", exc)
    assert not r["passed"]


def test_history_tracks_found_and_resolved(tmp_path):
    path = str(tmp_path / "history.json")
    r1 = policy.evaluate("demo:latest", vulns(), "HIGH")
    d1 = history.record(path, r1, now=1000)
    assert d1 == {"new": 4, "resolved": 0}
    r2 = policy.evaluate("demo:latest", vulns()[:2], "HIGH")
    d2 = history.record(path, r2, now=2000)
    assert d2 == {"new": 0, "resolved": 2}
    assert history.stale_images(path, 1, now=2000 + 7200) == ["demo:latest"]
    assert history.stale_images(path, 1, now=2000 + 60) == []


def test_exporter_and_digest(tmp_path):
    path = str(tmp_path / "history.json")
    history.record(path, policy.evaluate("demo:latest", vulns(), "HIGH"), now=1000)
    data = history.load(path)
    text = exporter.render(data)
    assert 'vuln_scanner_vulnerabilities{image="demo:latest",severity="CRITICAL"} 1' in text
    assert 'vuln_scanner_gate_passed{image="demo:latest"} 0' in text
    title, body = digest.build_digest(data, "daily", now=1500)
    assert "Daily" in title and "demo:latest" in body


def test_html_report_escapes(tmp_path):
    r = policy.evaluate("demo:latest", vulns(), "HIGH")
    r["active"][0]["title"] = "<script>alert(1)</script>"
    paths = report.write_reports(r, str(tmp_path))
    html_text = Path(paths["html"]).read_text()
    assert "<script>alert(1)" not in html_text and "&lt;script&gt;" in html_text
