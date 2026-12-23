#!/usr/bin/env bash
# Measures the latency the gateway adds, by running the same open-loop load
# against the mock upstream directly and then through the gateway.
#
#   scripts/bench/overhead.sh [rps] [seconds]
#
# Set DETECTOR_URL to include the guarded run (detector on the request path).
# Everything runs on localhost, so numbers exclude network hops; they isolate
# the gateway's own processing cost.
set -euo pipefail
cd "$(dirname "$0")/../.."
RPS="${1:-200}"; DUR="${2:-20}"
OUT=docs/results/bench
mkdir -p "$OUT" gateway/bin
(cd gateway && go build -o bin/ ./cmd/...)

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

gateway/bin/mockllm -addr 127.0.0.1:18081 -name primary   -ttfb 50ms -token-delay 2ms >/dev/null 2>&1 & pids+=($!)
gateway/bin/mockllm -addr 127.0.0.1:18082 -name secondary -ttfb 50ms -token-delay 2ms >/dev/null 2>&1 & pids+=($!)
GATEWAY_CONFIG=scripts/bench/gateway.bench.json GATEWAY_LISTEN_ADDR=127.0.0.1:18080 GATEWAY_ADMIN_ADDR=127.0.0.1:19100 \
  DETECTOR_URL="${DETECTOR_URL:-}" gateway/bin/gateway >/tmp/llmsec-bench-gateway.log 2>&1 & pids+=($!)
for _ in $(seq 50); do curl -sf 127.0.0.1:19100/readyz >/dev/null && break; sleep 0.1; done

run() { # label url key [extra loadgen flags]
  local label="$1" url="$2" key="$3"; shift 3
  gateway/bin/loadgen -label "$label" -url "$url" -key "$key" -rps "$RPS" -d "${DUR}s" -c 512 -stream "$@" \
    -out "$OUT/$label.json" >/dev/null
  python3 - "$OUT/$label.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); t = d["ttft_ms"]
print(f'{d["label"]:<10} rps={d["achieved_rps"]:7.1f} ok={d["status"].get("200",0):6d} '
      f'ttft p50={t["p50"]:7.2f} p95={t["p95"]:7.2f} p99={t["p99"]:7.2f} ms')
PY
}
run direct  http://127.0.0.1:18081/v1/chat/completions ""
run proxy   http://127.0.0.1:18080/v1/chat/completions sk-bench-proxy
if [[ -n "${DETECTOR_URL:-}" ]]; then
  # The detector is a model forward pass per unseen segment, so it sets its
  # own, much lower, sustainable rate. Two cases: prompts the scan cache has
  # seen (conversation history re-sent every turn) and prompts it has not.
  RPS="${GUARDED_RPS:-4}"
  run guarded-warm http://127.0.0.1:18080/v1/chat/completions sk-bench-guarded -attack 0 -pii 0
  run guarded-cold http://127.0.0.1:18080/v1/chat/completions sk-bench-guarded -attack 0 -pii 0 -unique
fi
