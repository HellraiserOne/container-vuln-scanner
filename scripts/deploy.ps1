<#
.SYNOPSIS
  One-command local setup on Windows 11: Python venv, dependencies, tests, optional dashboard.
.EXAMPLE
  .\scripts\deploy.ps1                 # setup + tests
  .\scripts\deploy.ps1 -Dashboard      # also start Prometheus + Grafana in Docker
#>
[CmdletBinding()]
param([switch] $Dashboard)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function Require($cmd, $hint) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "$cmd not found. $hint" }
}

Require python 'Install Python 3.10+ (winget install Python.Python.3.12).'
Require docker 'Install Docker Desktop.'
if (-not (Get-Command trivy -ErrorAction SilentlyContinue)) {
  Write-Warning 'trivy not found. Install with: scoop install trivy  (or choco install trivy), then reopen PowerShell.'
}

if (-not (Test-Path .venv)) { python -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --quiet -r requirements.txt
& .\.venv\Scripts\python.exe -m pytest -q
if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }

if (-not (Test-Path .env)) {
  Copy-Item config\scanner.env.example .env
  Write-Host 'Created .env - edit it to add webhooks and a Grafana password.' -ForegroundColor Yellow
}

if ($Dashboard) {
  docker compose --env-file .env -f dashboard/docker-compose.yml up -d
  Write-Host 'Grafana: http://localhost:3000 (user admin)  Prometheus: http://localhost:9090' -ForegroundColor Green
}

Write-Host "Ready. Try: .\.venv\Scripts\python.exe -m scanner.scan --image alpine:3.19" -ForegroundColor Green
