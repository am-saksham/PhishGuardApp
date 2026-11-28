# PhishGuard

Privacy-first mobile phishing protection built backward from four hard production constraints:
- **p99 blocking latency < 100ms** (90%+ resolved on-device in `< 15ms`)
- **False-positive rate < 0.1%**
- **Zero cleartext user URLs logged** (4-byte SHA-256 prefix k-anonymity)
- **Sub-$10/month v1 hosting cost**

**Current Status:** Phase 0 (Design Doc, Threat Model & Repo Hygiene)

## Architecture & Security Docs
- [RFC-001: Architecture & Production Constraints](docs/RFC-001-architecture.md)
- [Threat Model](docs/threat-model.md)

## Local Observability & Data Stack
Spin up Redis, PostgreSQL, Prometheus, and Grafana with a single command:

```bash
docker compose -f deploy/docker-compose.yml up -d
```

| Service | Local Endpoint | Purpose |
| :--- | :--- | :--- |
| Redis | `127.0.0.1:6379` | Hot 4-byte SHA-256 prefix index |
| PostgreSQL | `127.0.0.1:5432` | Authoritative Threat Ledger |
| Prometheus | `http://127.0.0.1:9090` | Tier 2 / Tier 3 metrics collection |
| Grafana | `http://127.0.0.1:3000` | Pre-provisioned SLO dashboards |

## CI Guardrails
Every push and pull request runs [.github/workflows/ci.yml](.github/workflows/ci.yml):
- `gitleaks` full-history secret scanning
- Docker Compose, YAML, and JSON validation
- Armed language formatters and unit test gates (`rustfmt` / `cargo test`, `gofmt` / `go test`, `ktlint` / Gradle unit tests, `pytest`) ready for Phases 1–4.
