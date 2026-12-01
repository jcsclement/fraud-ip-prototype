# Fraud IP detection prototype

A locally runnable version of the answer to (links below point into the project's interview-bank folder)
[Design a distributed system that detects fraud on billions of IP events](../interview-bank/fraud-ip-detection.md),
built with the stack from [the prototype proposal](../interview-bank/prototypes/fraud-ip-detection.md).
It runs at hundreds of events per second by default and was measured at 20,000 events/s on
under a third of a CPU core. Measured numbers: [RESULTS.md](RESULTS.md). Security notes and
the vulnerability scan: [SECURITY.md](SECURITY.md).

```
  k6 / curl ──► fraud-IP service (Go) ──SQL──► Postgres 17 (fraud_ip, cidr, wal_level=logical)
                writes ONLY to Postgres              │ WAL, pgoutput, slot fraud_slot
                                                     ▼
                                    Debezium 3.7 on Kafka Connect 4.4
                                    snapshot + stream, delete = tombstone
                                                     │
                     ┌───────────────────── Redpanda (Kafka API) ─────────────────────┐
                     │ pg.public.fraud_ip  compacted, 8 partitions  = the full fraud set │
                     │ ip-events           32 partitions                                 │
                     │ ip-verdicts         fraud hits                                    │
                     └──────────┬───────────────────────────────▲──────────────────────┘
  generator (Go) ── ip-events ──┤ every detector reads ALL       │ hits
  1% fraud, ground truth        │ change partitions (no group)   │
                                ▼                                 │
          detector  Option A: Roaring bitmap + IPv6 set + CIDR trie in memory  (0.5 µs)
          detector  Option B: Bloom filter, then Valkey SISMEMBER               (profile option-b)
          detector  Option B0: HTTP call to the service per event (via Toxiproxy) (profile option-b)
                                │ OTLP metrics
                                ▼
                 grafana/otel-lgtm: Grafana dashboard "Fraud IP detection"
```

## Run it

Needs Docker Desktop (Windows/macOS) or Docker Engine with Compose v2, about 4 GB free RAM,
and internet access for the first build. Everything is free and open source.

```bash
cp .env.example .env              # or: ./scripts/init-env.sh  (random passwords)
docker compose up -d --build --wait
```

Windows PowerShell: `Copy-Item .env.example .env`, then the same `docker compose` line.
The first build takes a few minutes (Go modules, Debezium plugin). After that a cold
start is about 35 s: Postgres starts, the API seeds 110,004 fraud entries, Debezium
snapshots them into the compacted topic, the detector bootstraps and only then reports
ready, and the generator starts at 500 events/s.

| What | Where |
|---|---|
| Grafana dashboard | http://localhost:3000/d/fraud-ip (anonymous read-only; admin password in `.env`) |
| Redpanda Console (topics, the Debezium connector) | http://localhost:8088 |
| Fraud-IP API | http://localhost:8080 |
| Detector stats / ask it about an IP | http://localhost:8081/stats, http://localhost:8081/check?ip=100.64.0.1 |
| Prometheus | http://localhost:9090 |

All ports bind to 127.0.0.1 only.

### Change the load

```bash
RATE=5000 docker compose up -d --no-deps generator      # events/s (default 500)
FRAUD_V4=1000000 EXPECTED_ROWS=1100004 docker compose up -d --build --wait   # bigger list, from scratch
```

### Option B side by side

```bash
docker compose --profile option-b up -d --wait
```

Adds Valkey, Toxiproxy, `detector-valkey` (Bloom filter in front of a Valkey lookup; CIDRs
stay in a small local trie because a key-value store cannot do longest-prefix match) and
`detector-rpc` (one HTTP call to the fraud-IP service per event, the anti-pattern). Each
has its own consumer group, so all three process the same events and the dashboard
compares them. Then slow the service down and watch only B0 suffer:

```bash
bash chaos/rpc-latency.sh 20          # +20 ms per call; remove with the printed curl
```

### Load test the add/remove API

```bash
docker compose --profile load run --rm --no-deps k6     # 50 req/s for 60 s, thresholds p99 < 100 ms
```

### Check everything

```bash
bash scripts/verify.sh       # 26 checks, about 2.5 minutes; exit 0 = all pass
```

It checks health, the bootstrap, a 60 s soak at RATE with zero mismatches against
ground truth, that an add through the API is enforced by the detector (and how fast), that a
remove is un-enforced, Option B/B0, k6, metrics, the dashboard and the unit tests.
On Windows run the scripts from Git Bash or WSL (they need `bash`, `curl` and `jq`; `winget install jqlang.jq`).

Other commands (`make` is optional; each target is a one-liner in the [Makefile](Makefile)):

| | |
|---|---|
| `make bench` | Roaring vs hash set vs flat 2^32 bitmap; `BENCH_N=50000000 make bench` for 50M entries |
| `make scan` | Trivy over every image and the Go modules (only needs Docker) |
| `bash chaos/stop-debezium.sh 60` | Stop CDC for 60 s while adding IPs; watch WAL retention, then catch-up with nothing lost |
| `bash chaos/restart-detector.sh` | Kill the detector during 200 adds; it re-bootstraps and misses none |
| `bash chaos/hot-ip.sh 0.3` | 30% of events from one IP: no effect on an in-memory lookup |
| `docker compose --profile option-b --profile load down -v` | Stop and delete everything |

## Work orders and the Ralph loop

Build the next prototype (or extend this one) by writing a work order and letting a
Ralph loop run Claude Code against it until the verify command passes.

1. Copy [specs/WORK_ORDER_TEMPLATE.md](specs/WORK_ORDER_TEMPLATE.md) to `specs/work-orders/002-<name>.md`.
2. Fill in the goal, the **fixed spec** (components the loop must not swap out), **acceptance
   criteria** written as measurable facts, small ordered tasks, and the `verify:` command in
   the front matter that exits 0 only when every criterion passes.
3. Run it:

   ```bash
   bash ralph/ralph.sh specs/work-orders/002-<name>.md          # macOS / Linux / Git Bash
   .\ralph\ralph.ps1 specs\work-orders\002-<name>.md            # Windows PowerShell
   ```

Each iteration starts Claude Code headless (`claude -p`) with a fresh context and the same
instructions ([ralph/PROMPT.md](ralph/PROMPT.md)): read the work order and the progress log,
do one item, run the verify command, tick the task, append to `specs/progress/<id>.md`.
The script then runs the verify command itself and stops when it passes or after
`max_iterations`. The agent may edit files and run docker, go, curl and the scripts in this
folder; set `RALPH_CLAUDE_FLAGS` to change that. The loop is not allowed to weaken a check
to make it pass. [specs/work-orders/001-fraud-ip-detection.md](specs/work-orders/001-fraud-ip-detection.md)
is the work order this project was built against.

## Code map

| Path | What |
|---|---|
| `cmd/fraudsvc` | Fraud-IP service: `POST/GET/DELETE /fraud-ips`, `/check`, TTL reaper. Postgres only. |
| `cmd/detector` | Change-stream bootstrap + readiness gate, event consumer, the three lookup modes, metrics |
| `cmd/generator` | `seed` (bulk-load the fraud list through the API) and `run` (events with ground truth) |
| `internal/fraudset` | Roaring bitmap, IPv6 set, CIDR trie, per-key version check; tests and benchmarks |
| `internal/ipgen` | Deterministic address plan so seeder and generator agree on the answer |
| `db/` | Schema, publication, least-privilege roles |
| `connect/` | Kafka Connect + Debezium image, connector config, topic creation |
| `grafana/` | Provisioned dashboard |
| `scripts/` | `verify.sh`, `scan.sh`, `init-env.sh` |

## What to show in the interview (5 minutes)

1. **The write path has no dual write.** Open `cmd/fraudsvc`: it has no Kafka client.
   Add an IP with curl, then show it in Redpanda Console on `pg.public.fraud_ip`, and
   `localhost:8081/check` turning to `fraud` about 250 ms later. "The DB commit and the event
   are the same thing, because the event is read from the WAL."
2. **Delete is a tombstone, the topic is the set.** Delete it, show the `null` value, explain
   compaction keeps the latest value per key so a new node can rebuild from offset 0.
3. **Readiness gate.** `bash chaos/restart-detector.sh`: READY in under a second with
   110k entries, 0 of 200 concurrent adds missed.
4. **The lookup is not the problem.** Dashboard: lookup p50 0.5 µs, 20k events/s on 30% of
   a core. Then the benchmark table: at 50M entries a flat 512 MB bitmap is 13 ns and
   lock-free, Roaring 100 MB at 740 ns. "I'd pick the flat bitmap for IPv4 at that size."
5. **Why not call the service?** Option B0 with 20 ms injected latency: e2e p99 goes from 10 ms
   to 100 ms and the detector now fails when the service fails. Option B (Bloom + Valkey)
   skips 99% of calls, but adds a dependency and cannot do CIDR matching.
6. **Operational honesty.** `bash chaos/stop-debezium.sh`: the replication slot holds WAL
   while CDC is down (`max_slot_wal_keep_size` caps it), and enforcement is stale for that
   window. That staleness is the number to alert on.

Line to use: "I built it locally: Postgres to Debezium to a compacted topic, an in-memory set
per detector. Lookups were half a microsecond, adds were enforced on every node in about
250 ms, and the verify loop caught two real CDC bugs along the way."

## Troubleshooting

- `required variable ... is missing`: create `.env` (see Run it).
- Docker Hub `429 Too Many Requests`: `docker login` (free account) or wait.
- Ports in use: change the left side of the `ports:` entries in `docker-compose.yml`.
- Scripts fail with `\r` errors on Windows: the repo's `.gitattributes` keeps LF; if you copied
  files by hand, run `git add --renormalize .` or convert the `.sh` files to LF.
- Changed `FRAUD_V4`? Also set `EXPECTED_ROWS` (= FRAUD_V4 + FRAUD_V4/10 + 4) and start from
  scratch with `down -v`.
