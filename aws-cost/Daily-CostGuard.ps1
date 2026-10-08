<#
.SYNOPSIS
  Daily end-of-work AWS cost check. Reports spend and finds billable resources left running.
.DESCRIPTION
  Safe by default: it only REPORTS. Add -Fix to stop idle compute and release unattached Elastic IPs.
  It never deletes data (volumes, snapshots, buckets, databases): those are listed for you to review.
  Resources tagged keep=true are always left alone.
.EXAMPLE
  .\Daily-CostGuard.ps1                       # report only
  .\Daily-CostGuard.ps1 -Fix                  # also stop running EC2/RDS, release unattached EIPs
  .\Daily-CostGuard.ps1 -Regions ap-south-1,us-east-1 -DailyLimitUsd 0.50
.NOTES
  Cost Explorer API calls cost about $0.01 each; this script makes 2 per run (~$0.60/month).
  Set -SkipCostExplorer to avoid even that and rely on the resource sweep plus the AWS Budget.
#>
[CmdletBinding()]
param(
  [string[]] $Regions = @('ap-south-1', 'us-east-1'),
  [double] $DailyLimitUsd = 0.50,
  [switch] $Fix,
  [switch] $SkipCostExplorer,
  [string] $Profile,
  [string] $LogDir = (Join-Path $PSScriptRoot 'logs')
)

$ErrorActionPreference = 'Stop'
# -File invocations (Task Scheduler) pass arrays as one string, so normalise it
$Regions = @($Regions | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim("'\" ") } | Where-Object { $_ })
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$logFile = Join-Path $LogDir ("costguard-{0:yyyy-MM-dd}.log" -f (Get-Date))
Start-Transcript -Path $logFile -Append | Out-Null

$base = @()
if ($Profile) { $base += @('--profile', $Profile) }
$findings = New-Object System.Collections.Generic.List[string]

function Invoke-Aws {
  param([string[]] $CliArgs, [string] $Region)
  $a = $CliArgs + $base
  if ($Region) { $a += @('--region', $Region) }
  $out = & aws @a --output json 2>&1
  if ($LASTEXITCODE -ne 0) { throw "aws $($CliArgs[0..1] -join ' ') failed: $out" }
  if ($out) { $out | ConvertFrom-Json } else { $null }
}

function Test-Keep($tags) {
  return [bool]($tags | Where-Object { $_.Key -ieq 'keep' -and $_.Value -ieq 'true' })
}

Write-Host "=== AWS cost guard $(Get-Date -Format 'yyyy-MM-dd HH:mm') ===" -ForegroundColor Cyan
$who = Invoke-Aws @('sts', 'get-caller-identity')
Write-Host "Account $($who.Account) as $($who.Arn)"

# 1. Spend so far (Cost Explorer lives in us-east-1)
if (-not $SkipCostExplorer) {
  $today = Get-Date
  $monthStart = Get-Date -Day 1 -Format 'yyyy-MM-dd'
  $tomorrow = $today.AddDays(1).ToString('yyyy-MM-dd')
  $yesterday = $today.AddDays(-1).ToString('yyyy-MM-dd')
  $todayStr = $today.ToString('yyyy-MM-dd')

  if ($today.Day -gt 1) {
    $mtd = Invoke-Aws @('ce', 'get-cost-and-usage', '--time-period', "Start=$monthStart,End=$tomorrow",
      '--granularity', 'MONTHLY', '--metrics', 'UnblendedCost') -Region 'us-east-1'
    $mtdCost = [double]$mtd.ResultsByTime[0].Total.UnblendedCost.Amount
    Write-Host ("Month-to-date spend: `${0:N2}" -f $mtdCost)
  }

  $day = Invoke-Aws @('ce', 'get-cost-and-usage', '--time-period', "Start=$yesterday,End=$todayStr",
    '--granularity', 'DAILY', '--metrics', 'UnblendedCost', '--group-by', 'Type=DIMENSION,Key=SERVICE') -Region 'us-east-1'
  $rows = $day.ResultsByTime[0].Groups |
    ForEach-Object { [pscustomobject]@{ Service = $_.Keys[0]; Usd = [double]$_.Metrics.UnblendedCost.Amount } } |
    Where-Object { $_.Usd -gt 0 } | Sort-Object Usd -Descending
  $dayTotal = ($rows | Measure-Object Usd -Sum).Sum
  Write-Host ("Yesterday's spend: `${0:N2}" -f $dayTotal)
  $rows | Select-Object -First 5 | ForEach-Object { Write-Host ("   {0,-45} `${1:N4}" -f $_.Service, $_.Usd) }
  if ($dayTotal -gt $DailyLimitUsd) {
    $findings.Add(("Yesterday's spend `${0:N2} exceeded the daily limit `${1:N2}" -f $dayTotal, $DailyLimitUsd))
  }
}

# 2. Resource sweep per region
foreach ($r in $Regions) {
  Write-Host "--- $r ---" -ForegroundColor Yellow

  # Running EC2 (compute is the usual surprise)
  $res = Invoke-Aws @('ec2', 'describe-instances', '--filters', 'Name=instance-state-name,Values=running') -Region $r
  foreach ($i in ($res.Reservations.Instances)) {
    if (Test-Keep $i.Tags) { continue }
    $findings.Add("[$r] EC2 running: $($i.InstanceId) ($($i.InstanceType))")
    if ($Fix) {
      Invoke-Aws @('ec2', 'stop-instances', '--instance-ids', $i.InstanceId) -Region $r | Out-Null
      Write-Host "   stopped $($i.InstanceId)" -ForegroundColor Green
    }
  }

  # Unattached EBS volumes (billed while they exist) - report only
  $vols = Invoke-Aws @('ec2', 'describe-volumes', '--filters', 'Name=status,Values=available') -Region $r
  foreach ($v in $vols.Volumes) {
    $findings.Add("[$r] Unattached EBS volume: $($v.VolumeId) ($($v.Size) GiB) - review and delete if unused")
  }

  # Unassociated Elastic IPs (public IPv4 is billed hourly)
  $addrs = Invoke-Aws @('ec2', 'describe-addresses') -Region $r
  foreach ($a in $addrs.Addresses | Where-Object { -not $_.AssociationId }) {
    $findings.Add("[$r] Unassociated Elastic IP: $($a.PublicIp)")
    if ($Fix -and $a.AllocationId -and -not (Test-Keep $a.Tags)) {
      Invoke-Aws @('ec2', 'release-address', '--allocation-id', $a.AllocationId) -Region $r | Out-Null
      Write-Host "   released $($a.PublicIp)" -ForegroundColor Green
    }
  }

  # NAT gateways (~$32+/month each) - report only
  $nats = Invoke-Aws @('ec2', 'describe-nat-gateways', '--filter', 'Name=state,Values=available') -Region $r
  foreach ($n in $nats.NatGateways) {
    $findings.Add("[$r] NAT gateway running: $($n.NatGatewayId) - costly; delete if not needed")
  }

  # Load balancers (hourly charge) - report only
  $lbs = Invoke-Aws @('elbv2', 'describe-load-balancers') -Region $r
  foreach ($lb in $lbs.LoadBalancers) {
    $findings.Add("[$r] Load balancer: $($lb.LoadBalancerName) - hourly charge")
  }

  # RDS instances
  $dbs = Invoke-Aws @('rds', 'describe-db-instances') -Region $r
  foreach ($d in $dbs.DBInstances | Where-Object { $_.DBInstanceStatus -eq 'available' }) {
    $tags = Invoke-Aws @('rds', 'list-tags-for-resource', '--resource-name', $d.DBInstanceArn) -Region $r
    $keep = [bool]($tags.TagList | Where-Object { $_.Key -ieq 'keep' -and $_.Value -ieq 'true' })
    if ($keep) { continue }
    $findings.Add("[$r] RDS running: $($d.DBInstanceIdentifier)")
    if ($Fix -and $d.DBInstanceClass -and -not $d.ReadReplicaSourceDBInstanceIdentifier) {
      try {
        Invoke-Aws @('rds', 'stop-db-instance', '--db-instance-identifier', $d.DBInstanceIdentifier) -Region $r | Out-Null
        Write-Host "   stopped $($d.DBInstanceIdentifier) (AWS auto-restarts stopped RDS after 7 days)" -ForegroundColor Green
      } catch { Write-Warning "Could not stop $($d.DBInstanceIdentifier): $_" }
    }
  }

  # EKS control planes ($0.10/hour each) - report only
  $eks = Invoke-Aws @('eks', 'list-clusters') -Region $r
  foreach ($c in $eks.clusters) { $findings.Add("[$r] EKS cluster: $c - ~`$73/month control plane") }

  # ECR repositories without a lifecycle policy (image storage grows silently)
  $repos = Invoke-Aws @('ecr', 'describe-repositories') -Region $r
  foreach ($repo in $repos.repositories) {
    & aws ecr get-lifecycle-policy --repository-name $repo.repositoryName --region $r @base 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
      $findings.Add("[$r] ECR repo '$($repo.repositoryName)' has no lifecycle policy - run Set-EcrLifecycle.ps1")
    }
  }
}

# 3. Summary
Write-Host ''
if ($findings.Count -eq 0) {
  Write-Host 'All clear: nothing billable left running.' -ForegroundColor Green
} else {
  Write-Host "$($findings.Count) item(s) need attention:" -ForegroundColor Red
  $findings | ForEach-Object { Write-Host "  - $_" }
  if (-not $Fix) { Write-Host "Re-run with -Fix to stop idle EC2/RDS and release unattached Elastic IPs." }
}

Stop-Transcript | Out-Null
if ($findings.Count -gt 0) { exit 1 } else { exit 0 }
