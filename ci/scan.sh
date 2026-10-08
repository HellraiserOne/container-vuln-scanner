#!/usr/bin/env bash
# CI helper (Jenkins, GitLab CI, any shell): installs deps, scans IMAGE, enforces the gate.
# Usage: IMAGE=myapp:1.0 SCAN_SEVERITY_THRESHOLD=HIGH ci/scan.sh
set -euo pipefail

: "${IMAGE:?Set IMAGE to the image to scan}"

if ! command -v trivy >/dev/null 2>&1; then
  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin
fi

python3 -m pip install --quiet --user -r requirements.txt
export PATH="$HOME/.local/bin:$PATH"

# Exit code 1 = policy failed, 2 = scanner error; either one fails the pipeline.
python3 -m scanner.scan --image "$IMAGE"
