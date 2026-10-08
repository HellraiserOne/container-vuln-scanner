"""Thin wrapper around the Trivy CLI with retry and result normalisation."""
from __future__ import annotations

import json
import subprocess
import time


class TrivyError(RuntimeError):
    """Raised when Trivy cannot produce a usable result."""


def scan(
    image: str,
    trivy_bin: str = "trivy",
    ignore_unfixed: bool = False,
    timeout: int = 900,
    retries: int = 3,
    backoff: float = 5.0,
    cache_dir: str | None = None,
) -> dict:
    """Run `trivy image` and return the parsed JSON document.

    Retries with exponential backoff because registry pulls and DB downloads
    are the most common transient CI failures.
    """
    cmd = [trivy_bin, "image", "--format", "json", "--quiet", "--scanners", "vuln"]
    if ignore_unfixed:
        cmd.append("--ignore-unfixed")
    if cache_dir:
        cmd += ["--cache-dir", cache_dir]
    cmd.append(image)

    last_error = "unknown error"
    for attempt in range(1, retries + 1):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if proc.returncode == 0:
                return json.loads(proc.stdout or "{}")
            last_error = (proc.stderr or "").strip()[-500:] or f"exit code {proc.returncode}"
        except FileNotFoundError as exc:
            raise TrivyError(f"Trivy binary not found: {trivy_bin}") from exc
        except subprocess.TimeoutExpired:
            last_error = f"timed out after {timeout}s"
        except json.JSONDecodeError as exc:
            last_error = f"invalid JSON from trivy: {exc}"
        if attempt < retries:
            time.sleep(backoff * 2 ** (attempt - 1))
    raise TrivyError(f"Scan of {image} failed after {retries} attempts: {last_error}")


def normalize(raw: dict) -> list[dict]:
    """Flatten Trivy's per-target results into a list of vulnerability dicts."""
    vulns: list[dict] = []
    for result in raw.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            vulns.append(
                {
                    "id": v.get("VulnerabilityID", "UNKNOWN"),
                    "pkg": v.get("PkgName", ""),
                    "installed": v.get("InstalledVersion", ""),
                    "fixed": v.get("FixedVersion", ""),
                    "severity": (v.get("Severity") or "UNKNOWN").upper(),
                    "title": v.get("Title") or v.get("Description", "")[:120],
                    "url": v.get("PrimaryURL", ""),
                    "target": result.get("Target", ""),
                }
            )
    return vulns
