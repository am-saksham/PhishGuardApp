# Lean Single-Node Production Stack (`~$6.50/month`)

All server-side components (`Caddy` automatic HTTPS + `edge-api` + `Redis` + `PostgreSQL` + hardened `sandbox-worker`) fit inside **1,472 MB** aggregate container memory limits on a single **$5.50–$6.50/mo** VPS (`2 vCPU / 2 GB RAM`, e.g., Hetzner `CX22`, DigitalOcean `$6` Basic, or AWS Lightsail `$5–$7`).

## Service Footprint

| Container | Role | Memory Limit | Network Isolation |
| :--- | :--- | :---: | :--- |
| `caddy` | Let's Encrypt HTTPS + `/health` & `/metrics` routing | `64 MB` | `edge_net`, `sandbox_metrics_net` |
| `edge-api` | Stateless Go Tier 2 + Feed Aggregator + Verdict Promoter | `256 MB` | `edge_net`, `data_net` |
| `redis` | Hot 4-byte SHA-256 index + rate limits + Redis Streams | `256 MB` | `data_net`, `sandbox_queue_net` |
| `postgres` | Authoritative `threat_hashes` ledger & delta history | `384 MB` | `data_net` |
| `sandbox-worker` | Locked Playwright + Pin-at-Connect SSRF Proxy (`--read-only`, `cap_drop: ALL`) | `512 MB` | `sandbox_queue_net`, `sandbox_net`, `sandbox_metrics_net` |

## Deploy

```bash
cd deploy/vps
cp .env.prod.example .env.prod
# Edit .env.prod with your DNS domain and generated secrets
chmod +x deploy.sh
./deploy.sh
```
