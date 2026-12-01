#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ ! -f .env.prod ]]; then
  echo "ERROR: Copy .env.prod.example to .env.prod and set domain/secrets first." >&2
  exit 1
fi

set -a
# shellcheck disable=SC1091
source .env.prod
set +a

docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --build

DOMAIN="${PHISHGUARD_DOMAIN:-localhost}"
echo "Waiting for edge-api HTTPS health check..."
for _ in $(seq 1 30); do
  if curl -fsS "https://${DOMAIN}/health" >/dev/null 2>&1; then
    echo "LIVE: https://${DOMAIN}/health and https://${DOMAIN}/metrics"
    exit 0
  fi
  sleep 2
done

echo "WARNING: HTTPS endpoint not reachable yet; inspect: docker compose -f docker-compose.prod.yml logs -f caddy edge-api" >&2
exit 1
