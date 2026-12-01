# Security notes

This is a local prototype. It is hardened so it is safe to run on a laptop on an untrusted
network, not so it is production-ready. Run `make scan` (or `bash scripts/scan.sh`) to
re-check images; it writes `scan-report.txt`.

## What is hardened

| Area | What this repo does |
|---|---|
| Network exposure | Every published port binds to `127.0.0.1`. Nothing listens on your LAN. Containers talk on the private compose network. |
| Secrets | No passwords in compose or code. All come from `.env` (git-ignored); `scripts/init-env.sh` generates random ones. Compose refuses to start if one is missing. The connector JSON reads the Debezium password with Kafka's `${env:DEBEZIUM_PASSWORD}` config provider, so it never appears in the Connect REST API. |
| Postgres | Three roles: `postgres` (owner, init only), `fraudsvc` (SELECT/INSERT/UPDATE/DELETE on `fraud_ip` only), `debezium` (`REPLICATION` + SELECT on `fraud_ip` + the heartbeat table). The publication is created by the owner, so Debezium needs neither superuser nor table ownership. `CREATE` on `public` revoked from PUBLIC. SCRAM-SHA-256 passwords. `max_slot_wal_keep_size=1GB` stops a dead connector from filling the disk. |
| Debezium | Current Debezium 3.7.1 on Apache Kafka 4.4 (official image), plugin pinned by SHA-256, Alpine packages upgraded at build. |
| Valkey | 9.2.1 (includes the 2025 Lua sandbox fixes, e.g. CVE-2025-49844 "RediShell"), `requirepass` set, persistence off. |
| Grafana | Admin password from `.env`; anonymous access is read-only Viewer. |
| Our Go services | Non-root user (uid 10001), read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`. Input validation on the API, plus a guardrail rejecting prefixes wider than /8 (IPv4) or /32 (IPv6), so a fat-fingered `0.0.0.0/0` cannot block the internet. Parameterized SQL only. |
| Supply chain | Every image pinned to an exact version; Go modules locked by `go.sum`. |

## Known gaps (acceptable locally, fix before anything real)

- **No TLS or auth on Kafka (Redpanda dev mode), Kafka Connect REST, Redpanda Console or the fraud-IP API.** Anyone with local shell access can add or remove fraud IPs. In production: mTLS or SASL/OAUTHBEARER on Kafka (Event Hubs uses Entra ID), Entra ID tokens + RBAC on the API, Connect behind a private endpoint.
- Redpanda runs in `dev-container` mode (fsync relaxed, single node, RF=1).
- Toxiproxy's API can redirect traffic; it is only in the `option-b` profile and bound to localhost.

## Vulnerability scan (Trivy 0.76.2, HIGH and CRITICAL, 2026-12-01)

| Image | HIGH+CRIT | Fix applied / why acceptable here |
|---|---|---|
| `fraud-ip-prototype` (our 3 Go binaries, Go 1.26.11) | **0** | |
| Go modules (`go.mod`) | **0** | `govulncheck ./...` also recommended; run `make scan` with Go installed |
| `valkey/valkey:9.2.1-alpine` | **0** | |
| `ghcr.io/shopify/toxiproxy:2.13.0` | 0 in the binary | (scanned a local build of the same release) |
| `apache/kafka:4.4.0` (base of our Connect image) | 12 (1 CRIT brotli) | Was 99 on Kafka 4.1.1. `apk upgrade` in `connect/Dockerfile` fixes the OS packages (brotli, expat, musl). Left: `lz4-java` 1.11.2 and `snappy-java` 1.1.10.7 bundled in Kafka; they need attacker-controlled compressed data, and the only producer here is our own code. Goes away when Kafka bumps them. |
| `postgres:17.12-alpine` | 33 (1 CRIT) | `db/Dockerfile` runs `apk upgrade` (fixes libxml2). The rest are Go stdlib CVEs in `gosu`, built with Go 1.24.6 by upstream. gosu only runs once at container start to drop root to the postgres user; it opens no network or TLS, so the net/http and crypto/tls CVEs are not reachable. |
| `grafana/k6:2.4.0` | 3 | Was 20 on 1.8.3. Remaining: musl, zlib in the base. k6 is a one-shot tool you run by hand against localhost. |
| `grafana/otel-lgtm:0.41.2` | 35 (0 CRIT) | All in bundled third-party binaries (Grafana data-source plugins, Tempo, OBI, Prometheus' Go deps). Latest release; nothing to change without rebuilding Grafana. Bound to localhost, anonymous users read-only. |
| `redpandadata/redpanda:v26.3.1` | 128 (0 CRIT, 71 with fixes) | Debian 13 base packages in the vendor image (latest release). Not exposed beyond localhost; upgrade when Redpanda ships a new image. In production you would use the managed service. |
| `redpandadata/console:v2.8.20` | 4 | `go-jose` JWT parsing (DoS) and `kiota-http-go`: only reachable when Console auth/OIDC is enabled, which it is not here. Console v3 fixes them but changes the config format. |

Note: the `apk upgrade` steps run when you build on your machine; they could not run in
the environment where these numbers were measured (Alpine's CDN was blocked), so the
postgres and Connect counts above are before that step and yours should be lower.
