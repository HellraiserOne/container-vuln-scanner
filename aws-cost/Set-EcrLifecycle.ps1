<#
.SYNOPSIS
  Applies a lifecycle policy to an ECR repository so old images expire automatically
  (ECR storage is billed per GB-month; scanned images pile up quickly).
.EXAMPLE
  .\Set-EcrLifecycle.ps1 -Repository myapp -Region ap-south-1 -KeepImages 10
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Repository,
  [string] $Region = 'ap-south-1',
  [int] $KeepImages = 10
)

$ErrorActionPreference = 'Stop'
$policy = @{
  rules = @(@{
      rulePriority = 1
      description  = "Keep only the last $KeepImages images"
      selection    = @{ tagStatus = 'any'; countType = 'imageCountMoreThan'; countNumber = $KeepImages }
      action       = @{ type = 'expire' }
    })
} | ConvertTo-Json -Depth 6

$file = New-TemporaryFile
try {
  Set-Content -Path $file -Value $policy -Encoding ascii
  $uri = 'file://' + ($file.FullName -replace '\\', '/')
  aws ecr put-lifecycle-policy --repository-name $Repository --region $Region --lifecycle-policy-text $uri
  if ($LASTEXITCODE -ne 0) { throw 'put-lifecycle-policy failed' }
  Write-Host "Lifecycle policy applied to $Repository (keep last $KeepImages)" -ForegroundColor Green
}
finally { Remove-Item $file -Force -ErrorAction SilentlyContinue }
