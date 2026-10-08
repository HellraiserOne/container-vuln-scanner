"""CLI entry point: scan one or more images and enforce the policy.

Exit codes: 0 = passed, 1 = policy failed, 2 = scanner error.
"""
from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass

from . import history, notify, policy, report, trivy_runner


@dataclass
class Config:
    threshold: str = "HIGH"
    ignore_unfixed: bool = False
    exceptions_file: str = "config/exceptions.yaml"
    out_dir: str = "reports"
    retries: int = 3
    notify_on: str = "fail"  # fail | always | never
    trivy_bin: str = "trivy"
    cache_dir: str | None = None

    @property
    def history_file(self) -> str:
        return os.path.join(self.out_dir, "history.json")


def config_from_env() -> Config:
    env = os.getenv
    return Config(
        threshold=env("SCAN_SEVERITY_THRESHOLD", "HIGH").upper(),
        ignore_unfixed=env("SCAN_IGNORE_UNFIXED", "false").lower() == "true",
        exceptions_file=env("SCAN_EXCEPTIONS_FILE", "config/exceptions.yaml"),
        out_dir=env("SCAN_OUT_DIR", "reports"),
        retries=int(env("SCAN_RETRIES", "3")),
        notify_on=env("NOTIFY_ON", "fail").lower(),
        trivy_bin=env("TRIVY_BIN", "trivy"),
        cache_dir=env("TRIVY_CACHE_DIR") or None,
    )


def scan_one(image: str, cfg: Config) -> int:
    try:
        raw = trivy_runner.scan(
            image,
            trivy_bin=cfg.trivy_bin,
            ignore_unfixed=cfg.ignore_unfixed,
            retries=cfg.retries,
            cache_dir=cfg.cache_dir,
        )
    except trivy_runner.TrivyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if cfg.notify_on != "never":
            notify.error_alert(image, str(exc))
        return 2

    vulns = trivy_runner.normalize(raw)
    exceptions = policy.load_exceptions(cfg.exceptions_file)
    result = policy.evaluate(image, vulns, cfg.threshold, exceptions)
    paths = report.write_reports(result, cfg.out_dir)
    delta = history.record(cfg.history_file, result)

    c = result["counts"]
    print(
        f"{image}: {'PASSED' if result['passed'] else 'FAILED'} "
        f"(threshold {result['threshold']}) "
        f"C={c['CRITICAL']} H={c['HIGH']} M={c['MEDIUM']} L={c['LOW']} "
        f"waived={len(result['waived'])} new={delta['new']} resolved={delta['resolved']}"
    )
    print(f"Reports: {paths['html']}")

    if cfg.notify_on == "always" or (cfg.notify_on == "fail" and not result["passed"]):
        notify.scan_alert(result, os.getenv("REPORT_URL"))
    return 0 if result["passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Container image vulnerability scanner")
    p.add_argument("--image", "-i", action="append", required=True, help="Image to scan (repeatable)")
    p.add_argument("--threshold", choices=policy.SEVERITIES, help="Fail at or above this severity")
    p.add_argument("--ignore-unfixed", action="store_true", help="Ignore vulns without a fix")
    p.add_argument("--exceptions", help="Path to exceptions YAML")
    p.add_argument("--out-dir", help="Report output directory")
    p.add_argument("--notify-on", choices=["fail", "always", "never"])
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = config_from_env()
    if args.threshold:
        cfg.threshold = args.threshold
    if args.ignore_unfixed:
        cfg.ignore_unfixed = True
    if args.exceptions:
        cfg.exceptions_file = args.exceptions
    if args.out_dir:
        cfg.out_dir = args.out_dir
    if args.notify_on:
        cfg.notify_on = args.notify_on

    worst = 0
    for image in args.image:
        worst = max(worst, scan_one(image, cfg))
    return worst


if __name__ == "__main__":
    sys.exit(main())
