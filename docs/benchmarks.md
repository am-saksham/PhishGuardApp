# PhishGuard Benchmarks & ML Evaluation

- **Last Updated**: 2026-11-29
- **Measured Scope**: Phase 1 (Tier 1 Core) through Phase 5 (Observability, Hardware Profiling & Tier 3 Closed Loop)
- **Hardware / OS**: macOS (`arm64`), Poco `2201116SI` (`arm64-v8a`, Android `13`), Rust `1.98.1`, `ort v2.0.0-rc.15`, Go `1.24.0`, Python `3.11.4`, `lightgbm 4.7.0`, `k6`

---

## 1. Phase Exit Gate Summary

| Exit Gate Criterion | Target | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1: Tier 1 Local Scan p99** | `< 10 ms` (RFC budget `< 15 ms`) | **`0.034 ms`** (release, held-out Tranco)<br>**`0.299 ms`** (unoptimized debug test)<br>**`0.441 ms`** (`441 µs`, live `arm64-v8a` phone scan) | PASS |
| **Phase 1: Held-Out Tranco FPR** | `< 0.1%` | **`0.004%`** (`1 / 25,000` Python ONNX)<br>**`0.020%`** (`1 / 5,000` Rust `bench_tier1`) | PASS |
| **Phase 1: Domain-Grouped Test FPR** | `< 0.1%` | **`0.0447%`** (`8 / 17,912`, `0` domain overlap) | PASS |
| **Phase 1: ONNX Model Artifact Size** | `< 2 MB` | **`306.66 KB`** (`314,020` bytes) | PASS |
| **Phase 2 & 5: Edge Lookup Throughput & p99** | `1,000+ RPS` at `p99 < 40 ms` | **`1,199.90 RPS`** (`24,000` reqs), **`p99 = 12.63 ms`** (`p50 = 0.75 ms`, `0.00%` err) | PASS |
| **Phase 2–5: Cleartext URL Logging** | `0` cleartext URLs in logs | **`0`** cleartext URLs in automated, loadtest & E2E logs | PASS |
| **Phase 3: On-Device Android Stability** | Cold start, `0` loops, `>= 10` links | Cold start `1,838 ms`; Chrome handoff `0` loops; `12/12` links + offline fallback OK | PASS |
| **Phase 4: Tier 3 SSRF, Prompt Inj & Loop** | Block IMDS/rebinding + E2E loop | `44/44` pytest + `12/12` Go `-race` tests + live Redis/Chrome/Postgres/PGDL loop OK | PASS |
| **Phase 5: Live Observability & SLOs** | 5 Prometheus metrics + Grafana | `edge_lookup_duration_seconds`, `tier1_local_resolution_ratio`, `redis_cache_hit_ratio`, `sandbox_ssrf_blocked_total`, `sandbox_queue_lag` captured under live load | PASS |

---

## 2. Tier 1 On-Device Latency (`core-rust`)

Measured using [`bench_tier1.rs`](file:///Volumes/SSD_MAC/phishguard/core-rust/src/bin/bench_tier1.rs) (`cargo run --release --offline --bin bench_tier1`), covering full end-to-end `evaluate_url()` execution (URL canonicalization, ICANN eTLD+1 extraction, Safe-Browsing host-suffix/path-prefix SHA-256 hashing, `O(log N)` binary search over `92,313` malicious 4-byte prefixes, Tranco Top 100k Bloom filter check, 23-feature lexical extraction, and LightGBM ONNX inference via `ort`):

- **Cold engine initialization** (loading embedded `234.0 KB` Bloom filter, `360.6 KB` sorted prefix index, and `306.66 KB` ONNX Runtime session): **`41.26 ms`** (one-time per process startup).

| Workload Slice | Samples (`N`) | p50 | p95 | p99 | Tier 1 Lexical Escalation Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Top-100k Tranco** (Bloom allowlist slice) | 5,000 | `0.023 ms` | `0.028 ms` | **`0.032 ms`** | `0.0200%` (`1 / 5,000`) |
| **Held-out Tranco 150k..155k** (`0` Bloom hits) | 5,000 | `0.025 ms` | `0.030 ms` | **`0.034 ms`** | `0.0200%` (`1 / 5,000`) |
| **Debug Test Mixed Corpus** (`engine_tests`) | 1,000 | `0.119 ms` | `0.247 ms` | **`0.299 ms`** | — |

### Embedded Tier 1 Asset Footprint

| Asset | Purpose | Format | Size |
| :--- | :--- | :--- | :---: |
| `tranco_top100k.bloom` | Top 100k benign domain allowlist (`p = 0.0001`, `k = 13`) | `PGBF` v1 | `234.0 KB` |
| `malicious_prefixes.bin` | `92,313` sorted unique 4-byte SHA-256 threat prefixes | `PGPI` v1 | `360.6 KB` |
| `lexical_lgbm.onnx` | Quantized/compact LightGBM classifier (140 trees, `max_depth=6`) | ONNX opset 15 | `306.66 KB` |
| **Total Embedded Data Assets** | | | **`901.3 KB`** |

---

## 3. Lexical ML Model Evaluation (`ml-pipeline`)

### Dataset & Zero-Leakage Splitting

Sources snapshot recorded in [`dataset_manifest.json`](file:///Volumes/SSD_MAC/phishguard/ml-pipeline/data/dataset_manifest.json) (`2026-11-28T07:01:14Z`):
- **Malicious URLs (`92,760` valid canonicalized rows)**: OpenPhish (`300`), Phishing.Database active links (`50,000`), PhishTank `online-valid` (`42,467`). *(URLhaus skipped because unauthenticated `/downloads/csv_recent/` returned `410 Gone` and `URLHAUS_AUTH_KEY` was unset.)*
- **Benign URLs (`89,495` valid canonicalized rows)**: Procedurally generated deep URLs and bare apex URLs across Tranco ranks `1..150,000` (excluding any domain present in malicious feeds).
- **Splitting**: Grouped strictly by ICANN registered domain (`eTLD+1`) via `GroupShuffleSplit` (`108,756` train / `38,650` validation / `34,849` test; **`domain_overlap_count = 0`** across train, val, and test).

### Classification Metrics & Confusion Matrix (Threshold = `0.970172`)

| Evaluation Split | Samples | TP | FP | TN | FN | Precision | Recall | FPR | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Validation** (domain-grouped) | 38,650 | 9,233 | 6 | 17,951 | 11,460 | `99.935%` | `44.619%` | **`0.0334%`** | `0.9792` | `0.9828` |
| **Held-out Test** (domain-grouped) | 34,849 | 9,743 | 8 | 17,904 | 7,194 | `99.918%` | `57.525%` | **`0.0447%`** | `0.9849` | `0.9865` |
| **Unseen Tranco 150k..250k** | 25,000 | — | 1 | 24,999 | — | — | — | **`0.0040%`** | — | — |

> [!NOTE]
> Why lexical Recall is tuned to `57.5%` at `0.0447%` FPR: Tier 1's primary defense against known campaigns is the deterministic `4-byte` SHA-256 prefix index (`92,313` prefixes), while the lexical ONNX model acts as a zero-false-positive tripwire for unknown suspicious URLs that will escalate to Tier 2/3. Keeping FPR `< 0.05%` avoids breaking benign deep links (e.g. `/search?q=...`, `/docs/api`, `/products/item-42?ref=home`).

### Top Features by Gain

| Rank | Feature | Total Gain |
| :---: | :--- | :---: |
| 1 | `is_https` | 292,623 |
| 2 | `min_brand_levenshtein` | 127,626 |
| 3 | `path_len` | 89,508 |
| 4 | `digit_ratio_url` | 87,146 |
| 5 | `host_entropy` | 79,377 |
| 6 | `host_len` | 79,027 |
| 7 | `hyphen_count_path` | 72,773 |
| 8 | `path_query_entropy` | 59,925 |
| 9 | `url_len` | 45,694 |
| 10 | `subdomain_depth` | 40,837 |

---

## 4. Reproducing These Benchmarks

```bash
# 1. ML dataset, training, ONNX export, and asset generation
cd ml-pipeline
.venv/bin/pytest -v tests/
.venv/bin/python scripts/train_model.py
.venv/bin/python scripts/build_assets.py

# 2. Rust format, clippy, unit/parity tests, and release latency/FPR benchmark
cd ../core-rust
cargo fmt --all -- --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline -- --nocapture
cargo run --release --offline --bin bench_tier1

# 3. Edge API unit/race tests and 1,200 RPS k6 load test against Redis + PostgreSQL
cd ../edge-api
gofmt -l .
go vet ./...
go test -race -v ./...
cd ..
./loadtests/run_lookup_bench.sh
```

---

## 5. Tier 2 Edge API Performance & Feed Ingestion (`edge-api`)

### Live k6 Load Test ([`loadtests/lookup.js`](file:///Volumes/SSD_MAC/phishguard/loadtests/lookup.js))

Executed via [`run_lookup_bench.sh`](file:///Volumes/SSD_MAC/phishguard/loadtests/run_lookup_bench.sh) against the Phase 5 `edge-api` server backed by Docker Redis (`redis:7.4-alpine`), enforcing **live ES256 attestation JWT verification** and Redis token-bucket checks on every request:

| Metric | Measured Value (Phase 5 Re-run) | Phase 2 Baseline | Target |
| :--- | :---: | :---: | :---: |
| **Sustained Throughput** | **`1,199.90 req/s`** (`24,000` reqs / `20s`) | `1,199.98 req/s` | `1,000+ RPS` |
| **p50 (`med`) Latency** | **`0.75 ms`** (`750 µs`) | `0.728 ms` | — |
| **p90 Latency** | **`1.55 ms`** | — | — |
| **p95 Latency** | **`2.48 ms`** | `1.63 ms` | — |
| **p99 Latency** | **`12.63 ms`** | `5.56 ms` | `< 40 ms` |
| **Max Observed Latency** | `48.05 ms` | `26.18 ms` | — |
| **HTTP Failure / Check Error Rate** | **`0.00%`** (`48,000 / 48,000` checks passed) | `0.00%` | `< 1%` |
| **Cleartext URLs in Logs** | **`0`** | `0` | `0` |

---

## 6. Android Device Telemetry & Grafana Observability

Measured on physical USB hardware (**Poco `2201116SI`**, `arm64-v8a`, Android `13`):

| Metric | Measured Result |
| :--- | :--- |
| **Cold App Start (`MainActivity`)** | **`1,838 ms`** (`WaitTime: 1,855 ms`) |
| **On-Device Scan (`evaluate_url` in `libphishguard_core.so`)** | **`441 µs`** (`0.441 ms`) |
| **Baseline UI Memory (`TOTAL PSS` / `Native Heap`)** | **`113.6 MiB`** (`116,348 KB`) / `7.4 MiB` (`7,620 KB`) |
| **Active Post-ONNX + Bloom + 92k Index (`TOTAL PSS` / `Native Heap`)** | **`148.5 MiB`** (`152,069 KB`) / **`17.6 MiB`** (`18,016 KB`, `+10.2 MiB` delta) |
| **Idle CPU Usage & Battery Footprint** | **`0.0%` CPU idle** (`TIME+ 0:05.91` cumulative), zero background wake locks |
| **APK & Stripped Native Section Footprint** | `52 MiB` debug APK (`app-debug.apk`), `SHF_ALLOC` code+data: **`22.66 MiB`** (`libphishguard_core.so`) + `1.19 MiB` (`libc++_shared.so`) |

### Live Grafana SLO Dashboard

![PhishGuard Grafana SLO Overview](assets/grafana-slo-dashboard.png)

### Live Threat Feed Aggregation (`-run-feed-once`)

Verified end-to-end against Docker PostgreSQL (`postgres:16-alpine`) and Redis (`redis:7.4-alpine`):

| Feed Source | Fetched | Normalized / Added | Skipped | List Version |
| :--- | :---: | :---: | :---: | :---: |
| `openphish` | `300` | `300` | `0` | `1` |
| `phishtank` | `42,461` | `42,025` | `4` | `2` |
| `phishing_database` | `50,000` | `49,987` | `2` | `3` |
| **Total Active Ledger (`threat_hashes`)** | | **`92,304` full hashes** (`92,302` unique 4B prefixes) | | |
