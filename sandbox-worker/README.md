# `sandbox-worker` — PhishGuard Tier 3 Asynchronous Deep Inspection Sandbox

Runs off the critical path (`2–10 s`) inside a hardened container (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`, UID `10001`, `512 MB` RAM limit, `10 s` per-URL timeout):

- **Pin-at-Connect SSRF & DNS Rebinding Egress Proxy (`ssrf_proxy.py`, `ip_validator.py`)**: Resolves hostnames once, blocks RFC 1918 / loopback / link-local / CGNAT / IPv4-mapped IPv6 / cloud IMDS (`169.254.169.254`), caps redirects at `5` hops, and opens sockets directly to the validated numeric IP.
- **Multi-Signal Enrichment (`enricher.py`, `phash.py`)**: Traces redirect chains, queries RDAP domain age, inspects TLS `notBefore`, detects password/OTP inputs and cross-domain forms, and runs 64-bit 2D-DCT `pHash` logo matching against banking/UPI/tech brands.
- **Prompt-Injection-Hardened AI Triage (`triage_llm.py`, `scorer.py`)**: Invokes Gemini Flash-Lite strictly in the middle uncertainty band with randomized nonce tags (`<untrusted_dom_...>`), zero tools, JSON schema validation, and fail-closed deterministic weighting.
- **Redis Streams Loop (`worker.py`, `metrics.py`)**: Consumes query-stripped jobs from `pg:tier3:queue`, publishes verdicts to `pg:tier3:verdicts` for `edge-api` PostgreSQL -> Redis -> mobile delta promotion, and exposes Prometheus `/metrics` on `:8090`.

## Running Tests

```bash
pytest -v sandbox-worker/tests
```
