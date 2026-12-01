# `edge-api` — PhishGuard Tier 2 Privacy-Preserving Edge API

Stateless Go HTTP service backed by Redis and PostgreSQL:
- **Zero Cleartext User URLs**: Only 4-byte SHA-256 hex prefixes (`POST /v1/hashes:lookup`) enter the edge API. Access logs record only route, status, and latency.
- **k-Anonymity Prefix Lookup (`POST /v1/hashes:lookup`)**: Pipelined O(1) Redis `HSET`/`HKEYS` lookup returning matching 32-byte full hashes, `Cache-TTL-Seconds` header, and list version.
- **Delta Sync (`GET /v1/lists/diff?since_version=...`)**: Compact binary `PGDL` v1 net additions/removals stream computed from PostgreSQL `threat_delta_log`.
- **30-Minute Threat Feed Aggregator**: Normalizes OpenPhish, PhishTank, URLhaus (via `URLHAUS_AUTH_KEY`), and Phishing.Database using exact Tier 1 canonicalization rules, writes provenance to PostgreSQL, and updates Redis atomically.
- **Abuse Controls**: Atomic Redis Lua per-IP token-bucket rate limiter + ES256/RS256 Play Integrity / Firebase App Check JWT verification (zero hardcoded APK keys).
- **Tier 3 Async Enqueue & Report Protection (`POST /v1/sandbox:enqueue`, `POST /v1/reports`)**: Strips query strings and fragments (`scheme://host/path`) before enqueuing into Redis Streams (`pg:tier3:queue`), enforces Tranco Top 100k protected domain allowlist overrides + Sybil-resistant `/24`/`/48` quorum voting on reports, and promotes only sandbox-confirmed malicious URLs from `pg:tier3:verdicts` into PostgreSQL -> Redis -> mobile delta sync (`VerdictPromoter`).

## Running Tests

```bash
cd edge-api
gofmt -l .
go vet ./...
go test -race -v ./...
```
