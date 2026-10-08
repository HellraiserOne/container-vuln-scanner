<#
.SYNOPSIS
  Registers a Windows Task Scheduler job that runs Daily-CostGuard.ps1 every day after work.
.EXAMPLE
  .\Register-DailyTask.ps1 -Time 22:30
  .\Register-DailyTask.ps1 -Time 22:30 -Fix      # also stop idle EC2/RDS automatically
  Unregister-ScheduledTask -TaskName 'AWS-CostGuard' -Confirm:$false   # to remove
#>
[CmdletBinding()]
param(
  [string] $Time = '22:30',
  [string[]] $Regions = @('ap-south-1', 'us-east-1'),
  [switch] $Fix,
  [string] $TaskName = 'AWS-CostGuard'
)

$script = Join-Path $PSScriptRoot 'Daily-CostGuard.ps1'
$regionArg = $Regions -join ','
$cmd = "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -Regions $regionArg"
if ($Fix) { $cmd += ' -Fix' }

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $cmd
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
# Run when the PC wakes up if it was off at the scheduled time
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
  -Description 'Daily AWS billing guard' -Force | Out-Null
Write-Host "Scheduled '$TaskName' daily at $Time. Logs: $(Join-Path $PSScriptRoot 'logs')" -ForegroundColor Green
