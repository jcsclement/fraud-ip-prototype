#!/usr/bin/env bash
# Option B0 under a slow dependency: add 20 ms (+/-10) to every call from the rpc
# detector to the fraud-IP service. Its consumer lag and e2e latency climb; the
# local detector is unaffected. Needs: docker compose --profile option-b up -d
set -euo pipefail
LAT=${1:-20}
curl -sf -X POST localhost:8474/proxies/fraudsvc/toxics -H 'Content-Type: application/json' \
  -d "{\"name\":\"latency\",\"type\":\"latency\",\"attributes\":{\"latency\":$LAT,\"jitter\":10}}"; echo
echo "remove with: curl -X DELETE localhost:8474/proxies/fraudsvc/toxics/latency"
