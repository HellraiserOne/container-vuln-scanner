<#
.SYNOPSIS
  One-time setup: monthly AWS Budget with e-mail alerts (actual 50/80/100% and forecast 100%).
.EXAMPLE
  .\Setup-Budget.ps1 -Email you@example.com -MonthlyLimitUsd 5
.NOTES
  The first two AWS Budgets per account are free. Budgets alert you; they do not stop spending,
  which is why Daily-CostGuard.ps1 also exists.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Email,
  [double] $MonthlyLimitUsd = 5,
  [string] $BudgetName = 'devsecops-monthly-cap',
  [string] $Profile
)

$ErrorActionPreference = 'Stop'
$awsArgs = @()
if ($Profile) { $awsArgs += @('--profile', $Profile) }

$account = aws sts get-caller-identity --query Account --output text @awsArgs
if ($LASTEXITCODE -ne 0) { throw 'AWS CLI is not authenticated. Run: aws configure' }

$budget = @{
  BudgetName  = $BudgetName
  BudgetLimit = @{ Amount = "$MonthlyLimitUsd"; Unit = 'USD' }
  TimeUnit    = 'MONTHLY'
  BudgetType  = 'COST'
} | ConvertTo-Json -Depth 5

function New-Notification($type, $threshold) {
  @{
    Notification = @{
      NotificationType   = $type
      ComparisonOperator = 'GREATER_THAN'
      Threshold          = $threshold
      ThresholdType      = 'PERCENTAGE'
    }
    Subscribers = @(@{ SubscriptionType = 'EMAIL'; Address = $Email })
  }
}

$notifications = @(
  (New-Notification 'ACTUAL' 50),
  (New-Notification 'ACTUAL' 80),
  (New-Notification 'ACTUAL' 100),
  (New-Notification 'FORECASTED' 100)
) | ConvertTo-Json -Depth 6

$budgetFile = New-TemporaryFile
$notifFile = New-TemporaryFile
try {
  Set-Content -Path $budgetFile -Value $budget -Encoding ascii
  Set-Content -Path $notifFile -Value $notifications -Encoding ascii
  $b = 'file://' + ($budgetFile.FullName -replace '\\', '/')
  $n = 'file://' + ($notifFile.FullName -replace '\\', '/')
  aws budgets create-budget --account-id $account --budget $b --notifications-with-subscribers $n @awsArgs
  if ($LASTEXITCODE -ne 0) { throw 'create-budget failed (does a budget with this name already exist?)' }
  Write-Host "Budget '$BudgetName' created: `$$MonthlyLimitUsd/month, alerts to $Email" -ForegroundColor Green
}
finally {
  Remove-Item $budgetFile, $notifFile -Force -ErrorAction SilentlyContinue
}

Write-Host @"

Also do these once in the console (they are not scriptable with a normal IAM user):
  1. Billing > Billing preferences > enable 'Free Tier usage alerts' and 'CloudWatch billing alerts'.
  2. Enable MFA on the root account and never create root access keys.
"@
