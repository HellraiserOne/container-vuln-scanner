<#
.SYNOPSIS
  Pulls the latest scan history produced by GitHub Actions so the local dashboard shows CI results.
.EXAMPLE
  .\scripts\sync-history.ps1 -Repo HellraiserOne/container-vuln-scanner
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $Repo)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'Install GitHub CLI: winget install GitHub.cli' }

$tmp = Join-Path $env:TEMP 'scan-reports'
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
gh run download --repo $Repo --name scan-reports --dir $tmp
if ($LASTEXITCODE -ne 0) { throw 'No scan-reports artifact found yet (run the workflow first).' }
Copy-Item (Join-Path $tmp 'history.json') reports\history.json -Force
Write-Host 'reports\history.json updated.' -ForegroundColor Green
