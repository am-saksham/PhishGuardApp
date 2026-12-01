# `core-rust` — PhishGuard Tier 1 On-Device Engine

Standalone, zero-UI Rust library implementing Tier 1 link evaluation (`< 15 ms` critical-path budget; `< 10 ms` p99 exit gate):

- **URL Canonicalizer & Hashing (`canonicalizer.rs`)**: Lowercase host, IDNA/punycode decoding, dot-segment resolution, fragment removal, default port stripping, Safe-Browsing-style host-suffix/path-prefix expressions, and SHA-256 + 4-byte prefix extraction.
- **Tranco Top 100k Bloom Filter (`bloom.rs`)**: Compact `234 KB` `PGBF` Bloom filter (`p = 0.0001`, `k = 13`) using deterministic SHA-256 double hashing.
- **Malicious 4-Byte Prefix Index (`prefix_index.rs`)**: Sorted binary `PGPI` index with `O(log N)` binary search (`< 1 ms`) and incremental delta merge (`apply_delta`).
- **Lexical ONNX ML (`features.rs`, `classifier.rs`)**: Exact 23-feature lexical extractor (bit-for-bit verified against `ml-pipeline`) driving a `307 KB` LightGBM ONNX model via `ort`.
- **UniFFI Bridge (`lib.rs`, `bin/uniffi-bindgen.rs`)**: Exposes `evaluate_url(raw_url: String) -> LocalVerdict` and `PhishGuardEngine` to Android Kotlin callers.

## Commands

```bash
# Format, lint, and run unit + Python/Rust parity + latency tests
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets

# Run held-out Tranco & top-100k Tier 1 latency/FPR benchmark (release build)
cargo run --release --bin bench_tier1

# Generate Kotlin UniFFI bindings (Phase 3)
cargo build --release
cargo run --bin uniffi-bindgen -- generate \
  --library target/release/libphishguard_core.dylib \
  --language kotlin \
  --out-dir ../mobile-android/app/src/main/java
```
