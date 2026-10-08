# Container Image Vulnerability Scanner with Reporting

Scans Docker images with Trivy, fails CI builds above a severity threshold, writes HTML/JSON reports, alerts Slack/Teams, and tracks history in Prometheus + Grafana. Everything runs on your own machine and in GitHub Actions, so AWS cost stays near zero.

## Architecture

```
image -> trivy_runner (retry) -> policy (threshold + exceptions) -> report (HTML/JSON)
                                      |                              |
                                      +-> notify (Slack/Teams)       +-> history.json
history.json -> exporter (:9102) -> Prometheus -> Grafana
```

| Module | Purpose |
|---|---|
| `scanner/scan.py` | CLI. Exit 0 = pass, 1 = policy failed, 2 = scanner error |
| `scanner/trivy_runner.py` | Runs Trivy with retries and error handling |
| `scanner/policy.py` | Severity threshold, unfixed-CVE option, expiring exceptions |
| `scanner/report.py` | HTML + JSON reports |
| `scanner/notify.py` | Slack/Teams alerts, separate critical channel |
| `scanner/digest.py` | Daily/weekly summary |
| `scanner/history.py` | Per-image history (detected / resolved / pending) |
| `scanner/rescan.py` | Rescan images after N days or when patched |
| `scanner/exporter.py` | Prometheus metrics endpoint |

## Quick start (Windows 11, PowerShell)

```powershell
scoop install trivy            # or: choco install trivy
.\scripts\deploy.ps1 -Dashboard
.\.venv\Scripts\python.exe -m scanner.scan --image alpine:3.19
```

Grafana: http://localhost:3000 (user `admin`, password from `.env`). Prometheus: http://localhost:9090.

## Configuration

Copy `config/scanner.env.example` to `.env`. Key settings: `SCAN_SEVERITY_THRESHOLD`, `SCAN_IGNORE_UNFIXED`, `NOTIFY_ON`, `SLACK_WEBHOOK_URL`, `TEAMS_WEBHOOK_URL`. Never commit `.env`; in CI use repository secrets.

### Exceptions
Add approved CVEs to `config/exceptions.yaml`. Each needs a reason, approver and expiry; expired entries stop applying automatically.

## CI/CD

- **GitHub Actions**: `.github/workflows/scan.yml` (add `SLACK_WEBHOOK_URL` / `TEAMS_WEBHOOK_URL` as repo secrets).
- **Jenkins**: `ci/Jenkinsfile`, which calls `ci/scan.sh`.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `trivy not found` | Install it and reopen PowerShell |
| First scan is slow | Trivy is downloading its DB; set `TRIVY_CACHE_DIR` to reuse it |
| Exit code 2 | Scanner error (network, Docker daemon down, image missing); check the log, retries are automatic |
| Grafana empty | Run a scan first, then confirm http://localhost:9102/metrics shows data |
| No alerts | Check webhook env vars and `NOTIFY_ON` |

## Keeping AWS billing low

See [docs/COST-OPTIMIZATION.md](docs/COST-OPTIMIZATION.md). In short: run the daily guard after work.

```powershell
aws configure
.\aws-cost\Setup-Budget.ps1 -Email you@example.com -MonthlyLimitUsd 5   # once
.\aws-cost\Register-DailyTask.ps1 -Time 22:30 -Fix                      # once
```
