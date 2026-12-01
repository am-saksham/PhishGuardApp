#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v k6 >/dev/null 2>&1; then
  echo "k6 not found. Install via: brew install k6"
  exit 1
fi

echo "1. Ensuring Redis & PostgreSQL are healthy via deploy/docker-compose.yml..."
docker-compose -f deploy/docker-compose.yml up -d redis postgres

for _ in $(seq 1 30); do
  if docker exec phishguard-redis redis-cli ping >/dev/null 2>&1 && \
     docker exec phishguard-postgres pg_isready -U phishguard -d phishguard >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "2. Seeding sample threat prefixes in Redis & minting ephemeral ES256 attestation token..."
docker exec phishguard-redis redis-cli HSET pg:p:7c9e1a4b 7c9e1a4b00000000000000000000000000000000000000000000000000000001 openphish >/dev/null
docker exec phishguard-redis redis-cli SET pg:list_version 1 >/dev/null

TOKEN_JSON=$(cd edge-api && go run ./cmd/devtoken)
export ATTESTATION_PUBLIC_PEM
ATTESTATION_PUBLIC_PEM=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["public_pem"])' <<< "$TOKEN_JSON")
export ATTESTATION_TOKEN
ATTESTATION_TOKEN=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["token"])' <<< "$TOKEN_JSON")

echo "3. Building and starting edge-api on 127.0.0.1:18080 (high burst limit for load test)..."
(cd edge-api && go build -o /tmp/phishguard-edge-api ./cmd/server)

EDGE_LISTEN_ADDR="127.0.0.1:18080" \
ENABLE_FEED_WORKER="false" \
ATTESTATION_REQUIRED="true" \
RATE_LIMIT_CAPACITY="1000000" \
RATE_LIMIT_REFILL_PER_SEC="100000" \
/tmp/phishguard-edge-api >/tmp/phishguard-edge-loadtest.log 2>&1 &
EDGE_PID=$!
trap 'kill "$EDGE_PID" >/dev/null 2>&1 || true; rm -f /tmp/phishguard-edge-api' EXIT

for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18080/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

echo "4. Running k6 benchmark at 1,200 RPS against http://127.0.0.1:18080/v1/hashes:lookup..."
TARGET_URL="http://127.0.0.1:18080/v1/hashes:lookup" \
TARGET_RPS="${TARGET_RPS:-1200}" \
DURATION="${DURATION:-20s}" \
k6 run loadtests/lookup.js

echo "5. Verifying zero cleartext URLs in edge-api loadtest logs:"
if grep -qE "https?://" /tmp/phishguard-edge-loadtest.log; then
  echo "ERROR: cleartext URL detected in edge-api logs!"
  exit 1
fi
echo "OK: 0 cleartext URLs in edge-api logs."
