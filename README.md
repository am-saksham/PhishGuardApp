# PhishGuard

Privacy-first mobile phishing defense engineered backward from four hard production constraints:
- **p99 Blocking Latency `< 100 ms`** — `90%+` of taps resolve locally on-device in **`< 1 ms`** (`0.034 ms` Rust benchmark p99; `0.441 ms` measured on-phone)
- **False-Positive Rate `< 0.1%`** — **`0.0447%`** held-out test FPR and **`0.0040%`** unseen Tranco Top 250k FPR
- **Zero Cleartext User URLs Logged** — 4-byte SHA-256 prefix k-anonymity lookups (`0` URLs in logs/DB)
- **Lean Production Cost `< $10/month`** — full server + async sandbox stack sized for a single **~$6.50/month** VPS (`1,472 MB` total container cap)

---

## System Architecture (4-Tier Pipeline)

```mermaid
flowchart TD
    Tap["User Taps Link (SMS / WhatsApp / In-App Browser)"] --> L0["Layer 0: Android VpnService DNS TUN + singleTop ACTION_VIEW"]
    L0 --> T1["Tier 1: On-Device Rust Core + ONNX (< 1 ms, Offline)"]

    T1 -->|"Tranco Bloom Hit + Clean Lexical Score (~90%+)"| Handoff["Explicit Handoff to Native Browser (0 Cloud Cost)"]
    T1 -->|"Confirmed Local Threat Index Hit"| BlockUI["High-Friction Warning Interstitial / NXDOMAIN"]
    T1 -->|"4B Prefix Collision OR Suspicious Lexical Score"| T2["Tier 2: Go Edge API k-Anonymity (300 ms Hard Timeout -> Offline Fallback)"]

    T2 -->|"Full 32B Hash Safe / Timeout"| Handoff
    T2 -->|"Full 32B Hash Malicious"| BlockUI
    T2 -->|"Uncached + Suspicious / Quorum Report"| Queue["Redis Streams pg:tier3:queue (Query & OTP Tokens Stripped)"]

    Queue --> T3["Tier 3: Hardened Playwright Sandbox (Pin-at-Connect SSRF Proxy, RDAP, TLS, pHash, Conditional Gemini)"]
    T3 -->|"Malicious Verdict -> pg:tier3:verdicts"| Prom["edge-api VerdictPromoter (Tranco Guarded) -> Postgres -> Redis -> PGDL Delta Sync"]
    Prom --> T1
```

### Live 45-Second Mobile Demo (`2201116SI` / Android 13)

Captured directly on physical `arm64-v8a` hardware ([full H.264 MP4](docs/assets/phishguard-demo.mp4)):
1. **Instant Safe Handoff -> Chrome**: `ACTION_VIEW` tap (`en.wikipedia.org/wiki/Phishing`) resolves locally via Tranco Bloom filter and hands off directly to native Chrome over `PhishGuardVpnService` (`tun0`).
2. **Offline Tier 1 Phishing Block**: With Tier 2 disconnected, a high-risk phishing link (`amazon-support-ticket99.cfd/unlock`, `0.994` ONNX lexical score) triggers the red interstitial with `"Offline verification only — cloud check timed out (300ms)"`.
3. **DNS-Level Block Inside In-App Browser**: Opening an OpenPhish domain (`na-apple16.xyz`) inside a Chrome Custom Tab (bypassing `ACTION_VIEW`) confirms the hash via Tier 2 k-anonymity, replies `NXDOMAIN`, pops PhishGuard's alert notification, and increments live blocked telemetry on the updated Compose shield dashboard.

![PhishGuard 45-second Android Demo](docs/assets/phishguard-demo.gif)

---

## Live Observability & Benchmark Proof

### Grafana SLO Dashboard Under Live `k6` Load

Captured during sustained `1,200 RPS` prefix lookup traffic (`edge_lookup_duration_seconds`, `tier1_local_resolution_ratio`, `redis_cache_hit_ratio`, `sandbox_queue_lag`, and `sandbox_ssrf_blocked_total`):

![PhishGuard Grafana SLO Overview](docs/assets/grafana-slo-dashboard.png)

### Tier 2 Edge API Throughput & Latency ([loadtests/lookup.js](loadtests/lookup.js))

Measured with live ES256 attestation verification, Redis Lua token buckets, and O(1) Redis `HKEYS` lookups:

| Metric | Phase 5 Run (`24,000` reqs) | Phase 2 Baseline | SLO Target |
| :--- | :---: | :---: | :---: |
| **Sustained Throughput** | **`1,199.90 req/s`** | `1,199.98 req/s` | `>= 1,000 req/s` |
| **p50 (`med`) Latency** | **`0.75 ms`** (`750 µs`) | `0.728 ms` | — |
| **p95 Latency** | **`2.48 ms`** | `1.63 ms` | — |
| **p99 Latency** | **`12.63 ms`** | `5.56 ms` | `< 40 ms` |
| **Max Observed Latency** | `48.05 ms` | `26.18 ms` | — |
| **Check Failure Rate** | **`0.00%`** (`48,000 / 48,000` passed) | `0.00%` | `< 1%` |
| **Cleartext URLs Logged** | **`0`** | `0` | `0` |

### Tier 1 Lexical LightGBM / ONNX Confusion Matrix (`Threshold = 0.970172`)

Trained strictly with **domain-grouped splits** (`0` registered-domain overlap across train/val/test; `306.66 KB` ONNX model):

| Split | Samples | TP | FP | TN | FN | Precision | Recall | FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Validation** | 38,650 | 9,233 | 6 | 17,951 | 11,460 | `99.935%` | `44.619%` | **`0.0334%`** | `0.9792` |
| **Held-Out Test** | 34,849 | 9,743 | 8 | 17,904 | 7,194 | `99.918%` | `57.525%` | **`0.0447%`** | `0.9849` |
| **Unseen Tranco 150k..250k** | 25,000 | — | 1 | 24,999 | — | — | — | **`0.0040%`** | — |

### Android Client Hardware Overhead (`2201116SI` / `arm64-v8a` / Android 13)

| Measurement | Result |
| :--- | :--- |
| **Cold Start (`MainActivity`)** | **`1,838 ms`** |
| **On-Device Rust + ONNX Scan (`evaluate_url`)** | **`441 µs`** (`0.441 ms`) |
| **Memory (`TOTAL PSS` / `Native Heap`)** | Baseline UI `113.6 MiB` (`7.4 MiB` native) -> Active w/ ONNX+Bloom `148.5 MiB` (`17.6 MiB` native, `+10.2 MiB` delta) |
| **Idle CPU / Power Overhead** | **`0.0%` CPU idle** (`TIME+ 0:05.91` cumulative), zero background polling timers or wake locks |
| **Native Footprint (`arm64-v8a`)** | `52 MiB` debug APK; `SHF_ALLOC` code+data footprint: `22.66 MiB` (`libphishguard_core.so`) + `1.19 MiB` (`libc++_shared.so`) |

---

## Trade-offs & Known Limitations

1. **Browser DNS-over-HTTPS (DoH) Bypassing Local VPN UDP/53 Inspection**:
   Android `VpnService` DNS interception (`10.0.0.1:53`) cleanly inspects system DNS queries across native apps and standard WebViews, while Chrome's built-in DoH or Android Private DNS (DNS-over-TLS on TCP/853) can bypass UDP/53 when enabled. PhishGuard mitigates this at Layer 0 via `ACTION_VIEW` Intent interception for messaging taps; full passive HTTPS SNI parsing inside `VpnService` (TCP/443 ClientHello inspection) is planned for v2.
2. **4-Byte SHA-256 Prefix Indexes vs. Full Bloom Filters on Tier 2 / Delta Sync**:
   A Bloom filter (`234 KB` for Tranco Top 100k) is ideal on-device for append-only allowlists, whereas dynamic threat feeds require frequent **deletions/expirations** (`revoke`) that standard Bloom filters cannot express without 4x-larger Counting Bloom arrays. Sorted 4-byte prefixes (`360.6 KB` for `92,313` entries) support compact `PGDL` binary `+add/-remove` delta patches (`~bytes/day`), yield `~1 in 2^32` hash-bucket collision rates on Tier 2 k-anonymity lookups, and return full 32-byte hashes only for matching buckets.
3. **High-Threshold Lexical Calibration (`0.970172` -> `57.5%` Recall at `0.0447%` FPR)**:
   On mobile link taps, falsely blocking one banking/checkout deep link destroys user trust. Tier 1 lexical ML is intentionally thresholded as a high-precision tripwire (`< 0.05%` FPR), relying on deterministic prefix hashes for known campaigns and Tier 3 sandbox detonation (which inspects rendered logos via `pHash`, DOM OTP/password forms, RDAP age, and hardened AI triage) off the critical path.
4. **Native `.so` Footprint vs. Zero Runtime Dependency**:
   Statically bundling ONNX Runtime (`libonnxruntime.a` + NNAPI) inside `libphishguard_core.so` yields `22.66 MiB` `SHF_ALLOC` (`32.75 MiB` unstripped) in exchange for identical LightGBM parity (`1.27e-7` diff) and zero missing `.so` failures across Android vendors. Replacing `ort` with pure-Rust compiled tree evaluation (`treelite` / generated `if/else` Rust codegen) is a straightforward follow-up to cut `libphishguard_core.so` under `2 MiB`.
5. **Single-Node Lean VPS Fault Domain**:
   Deploying Redis, PostgreSQL, `edge-api`, and `sandbox-worker` behind Caddy on one `~$6.50/mo` VPS (`2 vCPU / 2 GB RAM`) keeps v1 hosting below budget (`< $10/mo`) and enforces container isolation (`read_only: true`, `cap_drop: ALL`, `sandbox_queue_net`), but shares host hardware across tiers; high detonation bursts require autoscaling `sandbox-worker` onto ephemeral Firecracker/gVisor nodes.

---

## Implemented Modules & Production Deployment

- [core-rust/](core-rust/README.md) — Tier 1 URL canonicalization, `PGPI` `O(log N)` prefix index, Tranco Top 100k `PGBF` Bloom filter, ONNX inference (`ort`), RFC 1035 DNS/TUN parser & `NXDOMAIN` responder, and UniFFI bindings.
- [ml-pipeline/](ml-pipeline/README.md) — Reproducible dataset ingestion, zero-leakage domain-grouped LightGBM training, ONNX export, and embedded asset builder.
- [edge-api/](edge-api/README.md) — Go Tier 2 k-anonymity lookup (`POST /v1/hashes:lookup`), `PGDL` delta sync (`GET /v1/lists/diff`), query-stripped Tier 3 queuing (`POST /v1/sandbox:enqueue`), Tranco-guarded Sybil-quorum reports (`POST /v1/reports`), async `VerdictPromoter`, Prometheus metrics & `/health` + `/readyz`.
- [sandbox-worker/](sandbox-worker/README.md) — Hardened Playwright/Chromium worker with Pin-at-Connect SSRF/DNS-rebinding proxy, RDAP/TLS/DOM extractors, 64-bit DCT `pHash` brand matcher, and nonce-isolated conditional Gemini Flash-Lite triage.
- [mobile-android/](mobile-android/README.md) — Kotlin + Jetpack Compose Android client (`PhishGuardVpnService`, `LinkInterceptActivity`, explicit Chrome/browser handoff, risk-breakdown interstitial).
- [deploy/vps/](deploy/vps/README.md) — Lean `~$6.50/month` single-VPS production Docker Compose stack with automatic Caddy HTTPS terminating `/health`, `/metrics`, and `/v1/*`.
- [docs/RFC-001-architecture.md](docs/RFC-001-architecture.md), [docs/threat-model.md](docs/threat-model.md), [docs/benchmarks.md](docs/benchmarks.md) — Architecture, security threat model, and full benchmark reports.

## Local & Production Quickstart

```bash
# Local observability + data stack
docker compose -f deploy/docker-compose.yml up -d
# Optional: include hardened Tier 3 sandbox worker container
docker compose -f deploy/docker-compose.yml --profile sandbox up -d --build

# Production ~$6.50/mo HTTPS VPS deployment
cd deploy/vps && cp .env.prod.example .env.prod && ./deploy.sh
```

## CI Guardrails
Every push and pull request runs [.github/workflows/ci.yml](.github/workflows/ci.yml):
- `gitleaks` full-history secret scanning
- Docker Compose, YAML, and JSON validation
- `rustfmt` / `cargo clippy` / `cargo test`, `gofmt` / `go vet` / `go test -race`, `ktlint` / Gradle unit tests, and `pytest` across Phases 1–5.
