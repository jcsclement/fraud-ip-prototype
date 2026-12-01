#!/usr/bin/env bash
# Checks the completion criteria of specs/work-orders/001-fraud-ip-detection.md
# against the running stack. Exit 0 only if every check passes.
#
#   ./scripts/verify.sh               full run (~2.5 min, includes a 60 s soak)
#   SOAK=20 ./scripts/verify.sh       shorter soak
#   SKIP_OPTION_B=1 / SKIP_K6=1       skip those checks
set -uo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] && set -a && . ./.env && set +a

PROM=${PROM:-http://localhost:9090}
API=${API:-http://localhost:8080}
DET=${DET:-http://localhost:8081}
RATE=${RATE:-500}
SOAK=${SOAK:-60}
FRAUD_V4=${FRAUD_V4:-100000}
pass=0 fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
prom() { curl -sf "$PROM/api/v1/query" --data-urlencode "query=$1" | jq -r '.data.result[0].value[1] // "0"'; }
jget() { curl -sf "$1" | jq -r "$2"; }
now_ms() { date +%s%3N; }
command -v jq >/dev/null || { echo "jq is required"; exit 2; }

echo "== 1. stack is up"
for s in postgres redpanda connect fraudsvc detector generator otel-lgtm; do
  st=$(docker compose ps --format '{{.Service}} {{.State}} {{.Health}}' | awk -v s="$s" '$1==s {print $2, $3}')
  case "$st" in running*unhealthy*|"") bad "$s: ${st:-not running}";; running*) ok "$s $st";; *) bad "$s: $st";; esac
done

echo "== 2. detector bootstrapped the full set behind the readiness gate"
ready=$(jget "$DET/stats" .ready); v4=$(jget "$DET/stats" .ipv4); v6=$(jget "$DET/stats" .ipv6); cidr=$(jget "$DET/stats" .cidr)
if [ "$ready" = true ] && [ "${v4:-0}" -ge "$FRAUD_V4" ] && [ "${cidr:-0}" -ge 3 ]; then
  ok "ready with $v4 IPv4, $v6 IPv6, $cidr CIDR"
else bad "ready=$ready v4=$v4 v6=$v6 cidr=$cidr (want >= $FRAUD_V4 IPv4)"; fi

echo "== 3. sustained throughput for ${SOAK}s at RATE=$RATE with zero mismatches"
mm0=$(prom 'sum(detector_mismatches_total{mode="local"})')
p0=$(jget "$DET/stats" .processed); t0=$(now_ms)
sleep "$SOAK"
p1=$(jget "$DET/stats" .processed); t1=$(now_ms)
mm1=$(prom 'sum(detector_mismatches_total{mode="local"})')
eps=$(( (p1 - p0) * 1000 / (t1 - t0) ))
if [ "$eps" -ge $(( RATE * 95 / 100 )) ]; then ok "local detector processed $eps events/s"; else bad "only $eps events/s (target $RATE)"; fi
if [ "${mm0%.*}" = "${mm1%.*}" ]; then ok "0 new mismatches vs ground truth"; else bad "mismatches went $mm0 -> $mm1"; fi
lag=$(prom 'max(detector_consumer_lag{mode="local"})'); [ "${lag%.*}" -lt $(( RATE * 3 )) ] && ok "consumer lag $lag events" || bad "consumer lag $lag"

echo "== 4/5. add is enforced, remove is un-enforced (API -> Postgres -> Debezium -> topic -> detector)"
ip="198.19.250.$(( RANDOM % 250 + 1 ))"
curl -sf -X DELETE "$API/fraud-ips/$ip" >/dev/null 2>&1
t0=$(now_ms)
curl -sf -X POST "$API/fraud-ips" -H 'Content-Type: application/json' -d "{\"ip\":\"$ip\",\"reason\":\"verify\"}" >/dev/null
v=clean; for _ in $(seq 1 100); do v=$(jget "$DET/check?ip=$ip" .verdict); [ "$v" = fraud ] && break; sleep 0.1; done
add_ms=$(( $(now_ms) - t0 ))
[ "$v" = fraud ] && [ "$add_ms" -lt 5000 ] && ok "add enforced after ${add_ms} ms" || bad "add not enforced ($v after ${add_ms} ms)"
t0=$(now_ms)
curl -sf -X DELETE "$API/fraud-ips/$ip" >/dev/null
for _ in $(seq 1 100); do v=$(jget "$DET/check?ip=$ip" .verdict); [ "$v" = clean ] && break; sleep 0.1; done
del_ms=$(( $(now_ms) - t0 ))
[ "$v" = clean ] && ok "remove applied after ${del_ms} ms" || bad "remove not applied ($v)"

echo "== 6. Option B (Valkey + Bloom) and B0 (synchronous RPC)"
if [ -n "${SKIP_OPTION_B:-}" ] || ! docker compose ps --format '{{.Service}}' | grep -q detector-valkey; then
  echo "SKIP  option-b profile not running (docker compose --profile option-b up -d)"
else
  for m in valkey rpc; do
    r=$(prom "sum(rate(detector_events_total{mode=\"$m\"}[1m]))")
    [ "${r%.*}" -gt 0 ] && ok "$m detector processing ${r%.*} events/s" || bad "$m detector idle"
  done
  mv=$(prom 'sum(increase(detector_mismatches_total{mode="valkey"}[2m]))'); [ "${mv%.*}" = 0 ] && ok "valkey: 0 mismatches" || bad "valkey mismatches $mv"
  sk=$(prom 'sum(rate(detector_remote_lookups_total{result="bloom_skip"}[1m])) / sum(rate(detector_remote_lookups_total[1m]))')
  echo "      Bloom filter skipped ${sk} of Valkey calls"
fi

echo "== 7. k6 add/remove load test"
if [ -n "${SKIP_K6:-}" ]; then echo "SKIP  k6"
elif K6_DURATION=20s docker compose --profile load run --rm --no-deps -e K6_DURATION=20s k6 >/tmp/k6-verify.log 2>&1; then
  ok "k6 thresholds passed ($(grep -m1 'op:add' /tmp/k6-verify.log | sed 's/  */ /g; s/^ //'))"
else bad "k6 failed, see /tmp/k6-verify.log"; tail -20 /tmp/k6-verify.log; fi

echo "== 8. metrics in Prometheus"
for q in detector_events_total detector_lookup_duration_microseconds_bucket detector_e2e_latency_milliseconds_bucket \
         detector_change_staleness_milliseconds_bucket detector_consumer_lag generator_events_sent_total fraudsvc_request_duration_milliseconds_bucket; do
  n=$(curl -sf "$PROM/api/v1/query" --data-urlencode "query=count($q)" | jq -r '.data.result[0].value[1] // 0')
  [ "$n" != 0 ] && ok "$q" || bad "$q missing"
done
echo "      lookup p99 (local): $(prom 'histogram_quantile(0.99, sum by (le) (rate(detector_lookup_duration_microseconds_bucket{mode="local"}[1m])))') us"
echo "      staleness p99 (Postgres commit -> applied, incl. k6 churn): $(prom 'histogram_quantile(0.99, sum by (le) (rate(detector_change_staleness_milliseconds_bucket{mode="local"}[5m])))') ms"
echo "      e2e p99 (local):    $(prom 'histogram_quantile(0.99, sum by (le) (rate(detector_e2e_latency_milliseconds_bucket{mode="local"}[1m])))') ms"

echo "== 9. Grafana dashboard provisioned"
GRAFANA=${GRAFANA:-http://localhost:3000}
n=$(curl -sf -u "admin:${GRAFANA_ADMIN_PASSWORD:-admin}" "$GRAFANA/api/search?query=Fraud%20IP" | jq length)
[ "${n:-0}" -ge 1 ] && ok "dashboard 'Fraud IP detection' found" || bad "dashboard not found"

echo "== 10. unit tests"
if command -v go >/dev/null; then go test ./... >/tmp/go-test.log 2>&1 && ok "go test ./..." || { bad "go test"; tail /tmp/go-test.log; }
else MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd)":/src -w /src golang:1.26.11-alpine go test ./... >/tmp/go-test.log 2>&1 && ok "go test (in container)" || bad "go test"; fi

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
