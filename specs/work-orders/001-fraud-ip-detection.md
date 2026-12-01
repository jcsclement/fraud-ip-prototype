---
id: 001-fraud-ip-detection
title: Locally runnable fraud IP detection pipeline at hundreds of events/s
verify: ./scripts/verify.sh
max_iterations: 15
---

# Work order: fraud IP detection prototype

## Goal
Prove the model answer to interview-bank/fraud-ip-detection.md end to end on a laptop:
the fraud-IP service writes only to Postgres, Debezium turns commits into a compacted
topic, and every detector holds the full set in memory. Numbers to quote: lookup p99,
add-to-enforced time, events/s per core.

## Context
- Design: interview-bank/fraud-ip-detection.md; stack: interview-bank/prototypes/fraud-ip-detection.md
- Code in this folder; Go module at the root, one image with three binaries.

## Requirements (fixed spec)
- Fraud-IP service: Go `net/http`, add/remove/get, writes only to Postgres (no Kafka client)
- Postgres 17, `cidr` column, `wal_level=logical`, publication `fraud_pub` on `fraud_ip`
- Debezium Postgres connector on Kafka Connect: `pgoutput`, `snapshot.mode=initial`, tombstones, heartbeat;
  least-privilege `debezium` role (REPLICATION + SELECT), password via `${env:...}`
- Redpanda: `pg.public.fraud_ip` compacted, 8 partitions; `ip-events` 32 partitions; `ip-verdicts`
- Detector: Go + franz-go; change topic read on every node without a group; Roaring for IPv4,
  IPv6 hash set, CIDR trie; readiness gate; per-key version check
- Option B: Bloom filter in front of a Valkey lookup; Option B0: synchronous RPC through Toxiproxy
- Go event generator with ground truth (1% hits); k6 for the add/remove API
- OTel metrics to grafana/otel-lgtm; dashboard "Fraud IP detection"; Redpanda Console
- Free tools only; ports bound to 127.0.0.1; secrets only in .env

## Acceptance criteria (checked by scripts/verify.sh)
1. All services healthy after `docker compose up -d --wait`
2. Detector ready with the full seeded set (100,000 IPv4 + 10,001 IPv6 + 3 CIDR)
3. >= 95% of RATE (default 500 events/s) processed for 60 s, zero mismatches, lag < 3 x RATE
4. An API add is enforced by the detector in < 5 s
5. An API remove is un-enforced (tombstone applied)
6. Option B and B0 detectors process events; Valkey mode has zero mismatches
7. k6 add/remove thresholds pass
8. Throughput, lookup, e2e, staleness and lag metrics exist in Prometheus
9. Grafana dashboard provisioned
10. `go test ./...` passes

## Tasks
- [x] Fraud-IP service, schema, least-privilege roles
- [x] Debezium connector config and registration
- [x] Detector (local / valkey / rpc) with readiness gate and metrics
- [x] Generator (seed + run) with ground truth
- [x] Compose, Grafana dashboard, k6 script
- [x] verify.sh covering every criterion
- [x] Benchmarks and RESULTS.md
- [x] Security hardening and scan.sh

## Out of scope
Cloud deployment, Kubernetes, paid services, schema registry.

## Notes for the loop
- Docker Hub rate-limits anonymous pulls; retry later or `docker login`.
- On Windows run the scripts from Git Bash or WSL; keep LF line endings (.gitattributes).
