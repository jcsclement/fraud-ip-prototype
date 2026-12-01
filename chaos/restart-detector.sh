#!/usr/bin/env bash
# Kill the detector during a burst of adds: the new instance bootstraps from the
# compacted topic, reports ready only when caught up, and enforces every add.
set -euo pipefail; cd "$(dirname "$0")/.."
( for i in $(seq 1 200); do curl -sf -X POST localhost:8080/fraud-ips -H 'Content-Type: application/json' \
    -d "{\"ip\":\"198.19.88.$i\",\"reason\":\"chaos\"}" >/dev/null; done ) &
sleep 1; docker compose kill detector; docker compose up -d --no-deps --wait detector; wait
docker compose logs detector | grep -E "READY" | tail -1
miss=0; for i in $(seq 1 200); do [ "$(curl -s "localhost:8081/check?ip=198.19.88.$i" | jq -r .verdict)" = fraud ] || miss=$((miss+1)); done
echo "missing after restart: $miss of 200"
for i in $(seq 1 200); do curl -sf -X DELETE "localhost:8080/fraud-ips/198.19.88.$i" >/dev/null; done
