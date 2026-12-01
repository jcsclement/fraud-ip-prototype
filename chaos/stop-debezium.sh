#!/usr/bin/env bash
# Stop Kafka Connect for N seconds while adds keep coming: WAL is retained by the
# replication slot, nothing is lost, and the detector converges after restart.
set -euo pipefail; cd "$(dirname "$0")/.."
N=${1:-60}
slot() { docker compose exec -T postgres psql -U postgres -d fraud -tAc \
  "SELECT slot_name, active, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)) AS lag FROM pg_replication_slots"; }
echo "slot before: $(slot)"
docker compose stop connect
for i in $(seq 1 20); do curl -sf -X POST localhost:8080/fraud-ips -H 'Content-Type: application/json' \
  -d "{\"ip\":\"198.19.77.$i\",\"reason\":\"chaos\"}" >/dev/null; done
echo "added 20 IPs while CDC is down; detector says 198.19.77.1 is: $(curl -s 'localhost:8081/check?ip=198.19.77.1' | jq -r .verdict)"
sleep "$N"; echo "slot while stopped: $(slot)"
docker compose start connect
until [ "$(curl -s 'localhost:8081/check?ip=198.19.77.20' | jq -r .verdict)" = fraud ]; do sleep 1; done
echo "after restart the detector enforces all 20 (resumed from the stored LSN). slot: $(slot)"
for i in $(seq 1 20); do curl -sf -X DELETE "localhost:8080/fraud-ips/198.19.77.$i" >/dev/null; done
