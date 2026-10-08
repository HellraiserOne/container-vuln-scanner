"""Pass/fail policy: severity threshold plus time-boxed, approved exceptions."""
from __future__ import annotations

import datetime as dt
import fnmatch
from pathlib import Path

import yaml

SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def rank(severity: str) -> int:
    try:
        return SEVERITIES.index(severity.upper())
    except ValueError:
        return 0


def load_exceptions(path: str | None) -> list[dict]:
    """Load approved exceptions. Missing file means no exceptions."""
    if not path or not Path(path).is_file():
        return []
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return data.get("exceptions") or []


def _is_waived(vuln: dict, image: str, exceptions: list[dict], today: dt.date) -> dict | None:
    for exc in exceptions:
        if exc.get("id") != vuln["id"]:
            continue
        expires = exc.get("expires")
        if expires:
            if isinstance(expires, str):
                expires = dt.date.fromisoformat(expires)
            if expires < today:
                continue  # expired exceptions stop applying
        patterns = exc.get("images") or ["*"]
        if not any(fnmatch.fnmatch(image, p) for p in patterns):
            continue
        return exc
    return None


def evaluate(
    image: str,
    vulns: list[dict],
    threshold: str,
    exceptions: list[dict] | None = None,
    today: dt.date | None = None,
) -> dict:
    """Split findings into active vs waived and decide pass/fail."""
    today = today or dt.date.today()
    exceptions = exceptions or []
    active: list[dict] = []
    waived: list[dict] = []
    for v in vulns:
        exc = _is_waived(v, image, exceptions, today)
        if exc:
            waived.append({**v, "waiver_reason": exc.get("reason", "")})
        else:
            active.append(v)

    counts = {s: 0 for s in SEVERITIES}
    for v in active:
        counts[v["severity"] if v["severity"] in counts else "UNKNOWN"] += 1

    limit = rank(threshold)
    failing = [v for v in active if rank(v["severity"]) >= limit]
    return {
        "image": image,
        "threshold": threshold.upper(),
        "passed": not failing,
        "active": active,
        "waived": waived,
        "failing": failing,
        "counts": counts,
    }
