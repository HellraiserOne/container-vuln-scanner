# Cost Optimization

Goal: keep AWS spend near $0 while studying DevSecOps.

## Design choices
- Scanning runs in GitHub Actions (free tier) and locally. Trivy is free and open source.
- Prometheus and Grafana run in Docker on your PC, so there are no EC2, EKS, load balancer or NAT charges.
- If you push images to ECR, `aws-cost/Set-EcrLifecycle.ps1` expires old images, because storage grows silently.
- Trivy DB caching avoids repeated downloads.

## Daily routine after work
1. `Daily-CostGuard.ps1` runs from Task Scheduler (`Register-DailyTask.ps1`).
2. It reports spend and lists running EC2/RDS, unattached EBS volumes, idle Elastic IPs, NAT gateways, load balancers, EKS clusters and ECR repos without lifecycle rules.
3. With `-Fix` it stops running EC2/RDS and releases unattached Elastic IPs. It never deletes data. Tag anything to preserve `keep=true`.
4. Exit code 1 means something needs attention; logs are in `aws-cost/logs`.

## Safety net
`Setup-Budget.ps1` creates a monthly budget with email alerts at 50/80/100% actual and 100% forecast. Budgets alert but do not stop spend, which is why the daily guard exists.

## Caveats
- The PC must be on; the task runs when it wakes (`StartWhenAvailable`).
- Cost Explorer API calls cost about $0.01 each (2 per run). Use `-SkipCostExplorer` to avoid them.
- AWS restarts stopped RDS instances after 7 days.
- Stopped EC2 still bills for its EBS volumes; delete unused ones.
