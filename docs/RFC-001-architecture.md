# RFC-001: PhishGuard Architecture & Engineering Constraints

- **Status**: Proposed (Phase 0 Baseline)
- **Target Release**: v1 (Android-only)
- **Last Updated**: 2026-11-28
- **Owners**: PhishGuard Core Engineering

---

## 1. Context & Problem Statement

Mobile phishing increasingly bypasses traditional browser defenses. Most malicious links arrive via SMS, WhatsApp, Telegram, or social feeds and open inside embedded in-app browsers (Instagram, Facebook, LinkedIn), completely bypassing Android `Intent` filters and browser Safe Browsing hooks.

A naive cloud-first solution—intercepting every tap, forwarding the cleartext URL to an API, running WHOIS/Chromium/LLM inspection synchronously, and returning a verdict—fails across every production dimension:

1. **Tail latency explodes**: Synchronous headless browser + LLM checks take 2–10 seconds, destroying user experience on mobile networks.
2. **Privacy collapses**: Logging raw clicked URLs leaks sensitive user behavior, auth tokens (`?token=...`), and private documents onto server logs.
3. **Costs blow up**: Running headless Chromium and LLM triage on 100% of benign clicks (90%+ of traffic) breaks solo/low-cost infrastructure budgets.
4. **False positives break trust**: Blocking `amazon.in` or a banking OTP flow once causes immediate uninstalls.

PhishGuard works backward from four hard production constraints to build a **4-Tier Funnel** where **90%+ of clicks resolve locally on-device in <15ms with zero network calls**.

---

## 2. Hard Production Targets (Working Backward)

Every architectural choice in PhishGuard exists to satisfy these four non-negotiable v1 SLOs:

| Constraint | v1 Hard Target | Measurement & Enforcement | Scale Reference |
| :--- | :--- | :--- | :--- |
| **p99 Blocking Latency** | **< 100 ms** | Critical path budget: Tier 1 `< 15 ms` (Phase 1 exit gate `< 10 ms`), Tier 2 total `30–100 ms` (edge server `< 40 ms` p99), hard **300 ms** fail-open client timeout. | `< 100 ms` p99 globally |
| **False-Positive Rate (FPR)** | **< 0.1%** | Measured against held-out Tranco top domains + live click telemetry. Protected top-domain Bloom/allowlist overrides block false positives; Tier 3 uses calibrated multi-signal ensembles. | `< 0.05%` steady-state goal |
| **Cleartext URL Privacy** | **0 cleartext URLs logged** | Clients canonicalize and SHA-256 hash on device. Tier 2 accepts **4-byte SHA-256 prefixes only** (k-anonymity). Query strings stripped before Tier 3 detonation. Structured logs forbid URL fields. | Zero raw URLs in server logs/DB |
| **Hosting Cost (v1)** | **< $10 / month** | 90%+ resolution on-device keeps Tier 2 QPS small. Single modest compute node (`$4–$6/mo`) for Go edge API + Redis + Postgres + ephemeral burst Tier 3 workers; open/free feeds for v1. | `< $0.05` per 1M clicks at scale |

### Latency Budget Allocation (Critical Path)

```text
User Taps Link
  │
  ├─► [Tier 0: Android VpnService TUN / Intent]         ~1–2 ms  (DNS/SNI parse in Rust)
  │
  ├─► [Tier 1: On-Device Rust Core + ONNX]              < 15 ms  (Resolves 90%+ clicks locally; exit immediately)
  │       └─ Target p99: < 10 ms
  │
  └─► (Only Tier 1 prefix collisions or suspicious lexical score)
        └─► [Tier 2: Edge k-Anonymity Lookup]           30–100 ms total
              ├─ Network + TLS RTT:                     ~25–60 ms
              ├─ Edge API + Redis O(1) prefix lookup:   < 40 ms p99 (target < 15 ms)
              └─ Hard client timeout:                   300 ms (degrades to Tier 1 verdict)
```

Tier 3 (Deep Inspection Sandbox: headless Chromium + RDAP/CT + logo pHash + hardened LLM triage) runs **strictly off the critical path** (2–10s asynchronous pipeline). It never blocks a normal click.

---

## 3. Explicit Non-Goals for v1

To ship a disciplined, verifiable Android launch within a 7-week solo engineering roadmap, the following are **explicitly out of scope for v1**:

1. **No iOS Network Extension**:
   - iOS `NEPacketTunnelProvider` / `NEDNSProxyProvider` (15–50MB extension memory ceiling) and Safari Web Extension support are deferred to v2.
   - *Why*: Keeping `core-rust` portable via FFI preserves v2 readiness without doubling OS-integration surface area during v1.
2. **No In-App WebView Browser**:
   - PhishGuard will **never** trap safe or benign URLs inside a custom WebView.
   - *Why*: Custom WebViews break autofill, password managers, passkeys, deep links into banking/UPI apps, and user trust. Clean traffic hands off directly to the user's native default browser or target app; only confirmed/high-risk threats display a lightweight warning interstitial.
3. **No User Accounts**:
   - No sign-up, login, email, phone number, OAuth profile, or user-linked click history.
   - *Why*: Accounts introduce PII liabilities and contradict zero-knowledge link protection. Anti-abuse and quota control rely on **Google Play Integrity API** device attestation instead of user identities.
4. **No Full TLS MITM / Custom Root CA Installation**:
   - PhishGuard inspects outbound DNS queries, TLS ClientHello SNI hostnames via `VpnService`, and optional Intent URLs without decrypting HTTPS payloads.

---

## 4. Core 4-Tier Pipeline Architecture

```mermaid
flowchart TD
    Tap["User Taps Link (SMS, WhatsApp, In-App Browser)"] --> L0["Layer 0: Android VpnService TUN (DNS/SNI) + Optional Intent Handler"]
    L0 --> T1["Tier 1: core-rust On-Device Engine (<15ms, Offline)"]

    T1 -->|"Allowlist Hit & Clean Lexical Score (~90%+)"| Native["Native Handoff to Browser / Target App (0 Server Cost)"]
    T1 -->|"Confirmed Local 32B Hash Hit"| BlockUI["Warning Interstitial"]
    T1 -->|"4-Byte Prefix Collision OR Suspicious Lexical Score"| T2["Tier 2: Edge k-Anonymity Lookup (30-100ms, Go + Redis)"]

    T2 -->|"Full 32B Hash Verified Locally = Safe (or 300ms Timeout)"| Native
    T2 -->|"Full 32B Hash Verified Locally = Malicious"| BlockUI
    T2 -->|"Unknown + High Lexical Suspicion"| T3Soft["Soft Caution Prompt + Async Enqueue (Strip Query Params)"]

    T3Soft --> T3["Tier 3: Async Sandbox Worker (2-10s, Off Critical Path)"]
    T3 -->|"Headless Chromium + SSRF Guard + RDAP/CT + pHash + Hardened LLM"| Ledger[("PostgreSQL Threat Ledger")]
    Ledger -->|"Propagate <5s"| Redis[("Redis Prefix Index")]
    Redis -->|"Background Delta Sync"| T1
```

### Layer 0: OS-Level Interception (Android v1)
- **Local `VpnService` TUN Interface**: Captures outbound DNS queries and TLS ClientHello SNI hostnames across all apps—including Meta/LinkedIn in-app browsers that bypass Intent filters.
- **Loop Prevention**: Every outbound socket opened by PhishGuard itself (Tier 2 lookup, delta sync, telemetry) calls `VpnService.protect(socket)` before connecting.
- **Optional Default-Browser Intent Handler**: Captures full URL paths (`scheme://host/path?query`) for SMS/WhatsApp taps before delegating clean URLs directly to the user's chosen native browser (Chrome, Firefox, etc.) or deep-linked app.

### Tier 1: On-Device Engine (`core-rust`, `< 15ms`, Offline-Capable)
Shared Rust library compiled for Android via JNI / `flutter_rust_bridge` (future-ready for iOS FFI):
1. **Canonicalization & Hashing**: Punycode/IDN decoding, path normalization, fragment stripping, host-suffix and path-prefix expression generation (Safe Browsing v5 style), and SHA-256 hashing.
2. **Local Threat & Allowlist Store**:
   - **Tranco Top-N Bloom Filter**: Compact in-memory filter for high-reputation legitimate domains (eliminating needless cloud calls and capping false positives).
   - **4-Byte Prefix Threat List**: Compressed incremental delta-synced threat prefix store.
3. **On-Device Lexical ML**: Quantized `< 5 MB` LightGBM / Tiny Char-CNN binary classifier via ONNX Runtime Mobile (`< 5 ms` CPU inference) evaluating Shannon entropy, brand typosquatting edit distance, subdomain depth, IDN homographs, and high-abuse TLDs.

### Tier 2: Privacy-Preserving Edge Lookup (`edge-api`, `30–100ms` total / `< 40ms` p99 server)
- **Go HTTP API + Redis Cluster/Instance**: Chosen for predictable sub-20ms tail latency without heavy GC pauses.
- **k-Anonymity Prefix Protocol**: Client sends **only the 4-byte SHA-256 prefix** (never the raw URL). Edge returns all matching 32-byte full hashes plus a `cacheDuration` TTL. Client verifies full-hash match locally.
- **OHTTP-Ready Envelope**: Request contract is designed to sit cleanly behind an Oblivious HTTP (OHTTP) relay so the edge sees hash prefixes without client IPs, while the relay sees client IPs without decrypting payloads.
- **PostgreSQL Authoritative Ledger**: Stores threat provenance, feed source, TTL, confidence, appeals, and delta sync version sequence numbers.
- **Delta Sync Endpoint**: Serves compressed fixed-length hash prefix deltas to mobile clients in the background.

### Tier 3: Asynchronous Deep Inspection Sandbox (`sandbox-worker`, `2–10s`, Off Critical Path)
- **Trigger**: Only genuinely unknown domains flagged by Tier 1 lexical/heuristic signals are enqueued to an async broker (with **query parameters stripped** unless matching known open-redirect path patterns).
- **Isolated Detonation**: Ephemeral Playwright/Chromium inside isolated containers (Firecracker/gVisor in cloud production) routed through a **validating SSRF/DNS-rebinding egress proxy** (see [Threat Model](file:///Volumes/SSD_MAC/phishguard/docs/threat-model.md)).
- **Multi-Signal Extraction**: Redirect chain tracing (capped at 5 hops), RDAP domain age + Certificate Transparency logs, credential/password DOM form inspection, and perceptual hashes (`pHash`) of rendered screenshots against major banking/UPI/tech brand logos.
- **Hardened AI Triage**: Optional lightweight LLM invoked only when deterministic signals are ambiguous. Treated strictly as one bounded numeric feature inside a calibrated gradient-boosted model—never allowed to override deterministic blocklists.
- **Feedback Loop**: Confirmed phishing domains write to the PostgreSQL Threat Ledger, propagate to Redis within seconds, and reach mobile devices in the next background delta sync.

---

## 5. Critical Engineering Trade-Offs

1. **Never Detonate One-Time Links**:
   - *Risk*: Sandboxing `?token=...` links consumes single-use password-reset, magic-login, or OTP verification links before the user reaches them.
   - *Decision*: Strip query parameters and fragments prior to Tier 3 queueing unless the URL path matches an explicit allowlisted open-redirect pattern.
2. **Fail-Safe Degradation Policy**:
   - *Risk*: Poor mobile connectivity or Edge API downtime could hang every tap or trigger false blocks.
   - *Decision*: Enforce a strict **300ms** Tier 2 timeout. On timeout/network failure, fall back immediately to Tier 1's local verdict and display a subtle `"Offline verification only"` indicator—never freeze navigation or mislabel major sites.
3. **Abuse-Proof Community Reporting**:
   - *Risk*: Competitors or attackers weaponize user reports to DoS legitimate domains.
   - *Decision*: Require attested device weighted quorum (Play Integrity), mandatory Tier 3 confirmation before ledger promotion, and automated protected-domain allowlist overrides (detailed in [threat-model.md](file:///Volumes/SSD_MAC/phishguard/docs/threat-model.md)).
4. **Cost-First Traffic Shaping**:
   - *Risk*: Exceeding `< $10/mo` v1 budget under burst traffic.
   - *Decision*: Client-side caching using server-supplied `cacheDuration`, Tranco Bloom filter short-circuiting, Play Integrity rate limiting, and zero synchronous LLM calls keep >90% of traffic off the backend.

---

## 6. Monorepo Blueprint & Phased Exit Gates

```text
phishguard/
├── docs/              # RFC-001, Threat Model, Benchmarks
├── core-rust/         # Tier 1 shared engine (canonicalizer, Bloom, prefix index, ONNX)
├── edge-api/          # Tier 2 Go API (k-anonymity lookup, delta sync, feeds, Prometheus)
├── sandbox-worker/    # Tier 3 Playwright + SSRF proxy + RDAP + pHash + hardened LLM
├── mobile-android/    # Kotlin VpnService + Intent handler + JNI/FFI bridge
├── ml-pipeline/       # Reproducible dataset scripts, LightGBM training, ONNX export
├── loadtests/         # k6 scripts for Tier 2 throughput & tail latency
├── deploy/            # docker-compose.yml, Prometheus & Grafana configs
└── .github/workflows/ # CI: gitleaks secret scan, formatters, automated unit tests
```

No phase begins until the previous phase passes its **Hard Exit Gate**:

| Phase | Timeline | Focus Area | Hard Exit Gate (Definition of Done) |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Days 1–3 | RFC, Threat Model & Repo Hygiene | RFC-001 & Threat Model merged; `docker compose up` boots Redis, Postgres, Prometheus, Grafana cleanly; `gitleaks` & CI active on PRs. |
| **Phase 1** | Weeks 1–2 | Tier 1 On-Device Core (`core-rust` + ONNX) | `p99` local scan `< 10 ms`; `FPR < 0.1%` on held-out Tranco domains. |
| **Phase 2** | Week 3 | Tier 2 Privacy Edge API (Go + Redis) | `k6` proves `1,000+ RPS` at `p99 < 40 ms`; automated test confirms zero cleartext URLs in logs. |
| **Phase 3** | Weeks 4–5 | Android Interception & Native Handoff | Works offline, zero VPN routing/redirect loops, survives cold start & 10+ consecutive link taps. |
| **Phase 4** | Week 6 | Tier 3 Async Sandbox & SSRF Defense | Automated tests block `169.254.169.254` & DNS rebinding; indirect prompt injection tests pass; async delta loop verified end-to-end. |
| **Phase 5** | Week 7 | Observability, Benchmarks & Packaging | Live Grafana SLO dashboards, reproducible `docs/benchmarks.md`, 60-second demo capture, honest README. |
