"""Scan history used for found/resolved/pending tracking and the dashboard."""
from __future__ import annotations

import json
import time
from pathlib import Path

MAX_EVENTS = 5000


def load(path: str) -> dict:
    p = Path(path)
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"images": {}, "events": []}


def save(path: str, data: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(p)


def record(path: str, result: dict, now: float | None = None) -> dict:
    """Record one scan. Returns {'new': n, 'resolved': n} for this scan."""
    now = now or time.time()
    data = load(path)
    image = result["image"]
    entry = data["images"].setdefault(
        image, {"current": {}, "found_total": 0, "resolved_total": 0}
    )

    new_current = {f"{v['id']}|{v['pkg']}": v["severity"] for v in result["active"]}
    old_keys = set(entry["current"])
    new_keys = set(new_current)
    found = len(new_keys - old_keys)
    resolved = len(old_keys - new_keys)

    entry.update(
        current=new_current,
        found_total=entry["found_total"] + found,
        resolved_total=entry["resolved_total"] + resolved,
        last_scan=now,
        passed=result["passed"],
        waived=len(result["waived"]),
        threshold=result["threshold"],
    )
    c = result["counts"]
    data["events"].append(
        {
            "ts": now,
            "image": image,
            "passed": result["passed"],
            "critical": c["CRITICAL"],
            "high": c["HIGH"],
            "medium": c["MEDIUM"],
            "low": c["LOW"],
            "found": found,
            "resolved": resolved,
        }
    )
    data["events"] = data["events"][-MAX_EVENTS:]
    save(path, data)
    return {"new": found, "resolved": resolved}


def stale_images(path: str, older_than_hours: float, now: float | None = None) -> list[str]:
    now = now or time.time()
    data = load(path)
    cutoff = now - older_than_hours * 3600
    return [i for i, e in data["images"].items() if e.get("last_scan", 0) < cutoff]
