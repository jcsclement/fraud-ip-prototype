#!/usr/bin/env bash
# Scans every image in docker-compose.yml (all profiles) and the Go modules for
# known vulnerabilities with Trivy, plus govulncheck if Go is installed.
# Writes scan-report.txt. Needs only Docker.
#   ./scripts/scan.sh                 HIGH,CRITICAL
#   SEVERITY=CRITICAL ./scripts/scan.sh
set -uo pipefail
cd "$(dirname "$0")/.."
TRIVY_IMAGE=${TRIVY_IMAGE:-aquasec/trivy:0.76.2}
SEVERITY=${SEVERITY:-HIGH,CRITICAL}
CACHE=${TRIVY_CACHE:-$HOME/.cache/trivy}
mkdir -p "$CACHE"
# TRIVY_DOCKER_ARGS lets you add proxy/CA settings, e.g. "-e HTTPS_PROXY -v /etc/ssl/ca.crt:/ca.crt -e SSL_CERT_FILE=/ca.crt"
trivy() { docker run --rm ${TRIVY_DOCKER_ARGS:-} -v /var/run/docker.sock:/var/run/docker.sock -v "$CACHE":/root/.cache \
          -v "$PWD":/src:ro "$TRIVY_IMAGE" "$@" ${TRIVY_ARGS:-}; }

out=scan-report.txt
: > "$out"
images=$(docker compose --profile option-b --profile load config --images 2>/dev/null | sort -u)
echo "Scanning $(echo "$images" | wc -l) images for $SEVERITY ..." | tee -a "$out"
for img in $images; do
  docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null || { echo "!! cannot pull $img" | tee -a "$out"; continue; }
  echo "=== $img" | tee -a "$out"
  trivy image --quiet --severity "$SEVERITY" --ignore-unfixed=false --format table "$img" 2>&1 | tee -a "$out"
done
echo "=== Go modules (go.mod / go.sum)" | tee -a "$out"
trivy fs --quiet --scanners vuln --severity "$SEVERITY" /src 2>&1 | tee -a "$out"
if command -v govulncheck >/dev/null; then
  echo "=== govulncheck (reachable code only)" | tee -a "$out"
  govulncheck ./... 2>&1 | tee -a "$out"
else
  echo "(govulncheck not installed: go install golang.org/x/vuln/cmd/govulncheck@latest)" | tee -a "$out"
fi
echo; echo "Report: $out"
