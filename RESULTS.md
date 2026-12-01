# Results (measured)

Measured on 2026-12-01 in a 4 vCPU / 16 GB Linux cloud VM (Intel Xeon 2.1 GHz), Docker 29,
everything on one host. Your laptop numbers will differ; re-run `./scripts/verify.sh` and
`make bench` and replace these.

## Verify run (all 26 checks passed)

| Check | Result |
|---|---|
| Stack up from scratch (`down -v` then `up --wait`), incl. seeding 110,004 rows and the Debezium snapshot | about 35 s |
| Detector bootstrap from the compacted topic (110,004 records) to READY | 0.8 to 1.1 s |
| Sustained throughput, 60 s soak at RATE=500 | 499 to 500 events/s, **0 mismatches** vs ground truth |
| Add via API, enforced by the detector (client-measured, polling every 100 ms) | **150 to 300 ms** |
| Remove via API, un-enforced (tombstone applied) | 160 to 270 ms |
| Staleness p99, Postgres commit to applied in detector memory (incl. k6 churn) | ~200 ms |
| k6 add/remove API, 50 req/s | add p95 3.3 to 3.8 ms, 0 errors |

## The three options side by side (500 events/s each, same events)

| | A: local in-memory (recommended) | B: Bloom + Valkey | B0: sync RPC to the service |
|---|---|---|---|
| Lookup p50 | **0.46 µs** | 2.4 µs (99.2% skipped by Bloom) | 1.2 ms |
| Lookup p99 | **4.9 µs** | 347 µs | 4.5 ms |
| End-to-end p99 (produced to verdict) | 10 ms | 10 ms | 16 ms |
| E2E p99 with +20 ms latency injected on the service (Toxiproxy) | 10 ms | 10 ms | **100 ms** (budget blown) |
| Network calls per event | 0 | ~0.008 | 1 |
| Depends on the service being up | No | Valkey only | **Yes** |

End-to-end p99 of ~10 ms for A and B is dominated by the 5 ms producer linger and the
50 ms consumer fetch wait settings plus bucket resolution, not by the lookup.
Lookup p99 in A includes `time.Now()` overhead and goroutine scheduling; the benchmark
below is the pure cost.

## Headroom (local detector, 4 workers)

| RATE | Processed | Detector CPU | E2E p99 | Lookup p50 |
|---|---|---|---|---|
| 500/s | 500/s | ~2% | 10 ms | 0.46 µs |
| 5,000/s | 5,001/s | 13% of one core | 10 ms | 0.24 µs |
| 20,000/s | 20,006/s | **29% of one core** | 12 ms | 0.23 µs |

So one core handles roughly 60k to 70k events/s including JSON decode and metrics; the
design file's "~250k events/s/core" assumes a binary format and batch processing.

## Data structure benchmark (`make bench`, random IPv4 probes, single goroutine)

| Entries | Roaring bitmap | Go map[uint32] | Flat 2^32 bitmap |
|---|---|---|---|
| 1M | 275 ns, **2.1 MB** | 53 ns, 15 MB | **12 ns**, 512 MB |
| 10M | 593 ns, 20 MB | 70 ns, 116 MB | 11 ns, 512 MB |
| 50M | 743 ns, **100 MB** | 86 ns, 423 MB | **13 ns**, 512 MB |

Talking point: at 50M entries (the 5 GB Postgres table) the flat bitmap is both the fastest
and only 512 MB with lock-free atomic reads, so it beats Roaring once the list is large;
Roaring wins when the list is small or memory is tight. `Set.Contains` (RWMutex + trie),
4 goroutines in parallel on 1M entries: 161 ns.

## Failure drills (`chaos/`)

| Drill | Observed |
|---|---|
| `stop-debezium.sh 15`: Connect stopped, 20 adds made | Detector still says clean (expected), slot inactive with WAL retained (19 kB to 42 kB); after restart all 20 enforced, slot caught up |
| `restart-detector.sh`: detector killed during 200 adds | New instance READY in 0.8 s, **0 of 200 missing** |
| `rpc-latency.sh 20` | B0 e2e p99 10x worse; A and B unaffected |

## Bugs the verify loop caught

1. Tombstones arrive as the 4-byte JSON `null` (JsonConverter, schemas off), not an empty
   value, so removes were silently treated as upserts. Fixed in the detector.
2. Re-running the seeder re-emitted 110k identical CDC events (upsert bumped `version`
   even when nothing changed). Fixed with `ON CONFLICT ... WHERE ... IS DISTINCT FROM`,
   which writes no WAL for a no-op. Good interview point: idempotent writes keep CDC quiet.
