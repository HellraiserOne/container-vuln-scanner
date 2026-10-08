"""Slack and Microsoft Teams notifications with severity-based routing."""
from __future__ import annotations

import json
import os
import time
import urllib.request


def _post(url: str, payload: dict, retries: int = 3) -> bool:
    data = json.dumps(payload).encode("utf-8")
    for attempt in range(retries):
        try:
            req = urllib.request.Request(
                url, data=data, headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True
        except Exception:
            pass
        time.sleep(2**attempt)
    return False


def _teams_card(title: str, text: str) -> dict:
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium"},
                        {"type": "TextBlock", "text": text, "wrap": True},
                    ],
                },
            }
        ],
    }


def send(title: str, text: str, critical: bool = False) -> dict:
    """Send to every configured channel. Critical alerts prefer the critical webhook."""
    sent = {}
    slack = (
        os.getenv("SLACK_WEBHOOK_CRITICAL") if critical else None
    ) or os.getenv("SLACK_WEBHOOK_URL")
    if slack:
        sent["slack"] = _post(slack, {"text": f"*{title}*\n{text}"})
    teams = os.getenv("TEAMS_WEBHOOK_URL")
    if teams:
        sent["teams"] = _post(teams, _teams_card(title, text))
    return sent


def scan_alert(result: dict, report_url: str | None = None) -> dict:
    c = result["counts"]
    icon = "PASSED" if result["passed"] else "FAILED"
    critical = c["CRITICAL"] > 0 and not result["passed"]
    title = f"{'[CRITICAL] ' if critical else ''}Image scan {icon}: {result['image']}"
    lines = [
        f"Threshold: {result['threshold']}",
        f"Critical: {c['CRITICAL']}  High: {c['HIGH']}  Medium: {c['MEDIUM']}  Low: {c['LOW']}",
        f"Waived by exception: {len(result['waived'])}",
    ]
    for v in result["failing"][:5]:
        fix = f"fix {v['fixed']}" if v["fixed"] else "no fix yet"
        lines.append(f"- {v['severity']} {v['id']} in {v['pkg']} ({fix})")
    if len(result["failing"]) > 5:
        lines.append(f"...and {len(result['failing']) - 5} more")
    if report_url:
        lines.append(f"Report: {report_url}")
    return send(title, "\n".join(lines), critical=critical)


def error_alert(image: str, message: str) -> dict:
    return send(f"Scanner error: {image}", message)
