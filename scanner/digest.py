"""Daily / weekly summary of scan activity sent to Slack or Teams."""
from __future__ import annotations

import argparse
import sys
import time

from . import history, notify
from .scan import config_from_env


def build_digest(data: dict, period: str, now: float | None = None) -> tuple[str, str]:
    now = now or time.time()
    window = 86400 if period == "daily" else 7 * 86400
    events = [e for e in data["events"] if e["ts"] >= now - window]
    scans = len(events)
    failed = sum(1 for e in events if not e["passed"])
    found = sum(e["found"] for e in events)
    resolved = sum(e["resolved"] for e in events)

    lines = [
        f"Scans: {scans}  Failed gates: {failed}",
        f"New vulnerabilities: {found}  Resolved: {resolved}",
    ]
    open_by_image = []
    for image, entry in data["images"].items():
        sev = list(entry["current"].values())
        open_by_image.append(
            (image, sev.count("CRITICAL"), sev.count("HIGH"), len(sev), entry.get("passed"))
        )
    open_by_image.sort(key=lambda r: (-r[1], -r[2], -r[3]))
    for image, crit, high, total, ok in open_by_image[:10]:
        lines.append(f"- {image}: {total} open (C={crit}, H={high}) {'OK' if ok else 'FAILING'}")
    return f"{period.capitalize()} vulnerability digest", "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Send a scan activity digest")
    p.add_argument("--period", choices=["daily", "weekly"], default="daily")
    args = p.parse_args(argv)
    cfg = config_from_env()
    data = history.load(cfg.history_file)
    if not data["images"]:
        print("No scan history yet; nothing to send.")
        return 0
    title, text = build_digest(data, args.period)
    print(title)
    print(text)
    notify.send(title, text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
