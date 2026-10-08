"""Rescan images whose last scan is older than N hours.

New CVEs are published daily, so an image that passed last week can fail today.
Run this on a schedule (the GitHub Actions workflow does it daily).
"""
from __future__ import annotations

import argparse
import sys

from . import history
from .scan import config_from_env, scan_one


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Rescan stale images from history")
    p.add_argument("--older-than-hours", type=float, default=24.0)
    args = p.parse_args(argv)

    cfg = config_from_env()
    images = history.stale_images(cfg.history_file, args.older_than_hours)
    if not images:
        print("No stale images to rescan.")
        return 0
    print(f"Rescanning {len(images)} image(s): {', '.join(images)}")
    # Rescans report status but never block: the digest/alerts carry the signal.
    codes = [scan_one(i, cfg) for i in images]
    return 2 if 2 in codes else 0


if __name__ == "__main__":
    sys.exit(main())
