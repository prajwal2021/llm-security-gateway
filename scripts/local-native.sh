#!/usr/bin/env bash
# Runs the synchronous plane natively, without Docker: gateway, two mock
# upstreams and the detector, against a Postgres and a Redis you already have.
#
#   DATABASE_URL=postgres://localhost/llmsec REDIS_URL=redis://localhost:6379/0 scripts/local-native.sh
#
# DETECTOR_STUB=1 (default) uses the stub models; set it to 0 for real ones.
# Ctrl-C stops everything this script started.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${DATABASE_URL:?set DATABASE_URL}"; : "${REDIS_URL:?set REDIS_URL}"
(cd gateway && go build -o bin/ ./cmd/...)

pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done' EXIT
gateway/bin/mockllm -addr 127.0.0.1:8081 -name primary   -ttfb 80ms  -token-delay 5ms & pids+=($!)
gateway/bin/mockllm -addr 127.0.0.1:8082 -name secondary -ttfb 120ms -token-delay 5ms & pids+=($!)
(cd detector && DETECTOR_STUB="${DETECTOR_STUB:-1}" DETECTOR_HOST=127.0.0.1 DETECTOR_PORT=8000 REDIS_URL="$REDIS_URL" \
   exec .venv/bin/python -m llmsec_detector) & pids+=($!)
GATEWAY_CONFIG=gateway/config/gateway.json MIGRATE_ON_START=1 SEED_DEMO_TENANTS=1 \
  DETECTOR_URL=http://127.0.0.1:8000 DETECTOR_TIMEOUT="${DETECTOR_TIMEOUT:-3s}" \
  gateway/bin/gateway & pids+=($!)
wait
