#!/usr/bin/env bash
# Exercises autoscaling on the cluster created by `scripts/k8s-local.sh full`:
#
#   - HPA: sustained load from inside the cluster scales the gateway out on CPU
#     and back in afterwards.
#   - KEDA: the events that load produces create Kafka lag and a scoring
#     backlog, which scale the dispatcher (from zero) and the scorers.
#
#   scripts/k8s-scale-test.sh [rps] [seconds]
#
# Recorded output of one run: docs/results/k8s_scaling.txt
set -euo pipefail
RPS="${1:-300}"; DUR="${2:-200}"
CTX="kind-${CLUSTER:-llmsec}"
K="kubectl --context $CTX -n llmsec"

echo "== Load-test tenant (guards off, no rate limit), so the load is on the gateway itself"
$K exec deploy/postgres -- psql -U llmsec -d llmsec -qc "
  INSERT INTO tenants (id, name, api_key_hash, config) VALUES ('loadtest', 'Load test (guards off)',
    sha256('sk-loadtest-local-only'::bytea),
    '{\"rate_limit\":{\"rps\":100000,\"burst\":100000},\"max_concurrency\":100000,
      \"providers\":[\"mock-primary\",\"mock-secondary\"],
      \"policy\":{\"injection\":{\"threshold\":0.85,\"action\":\"off\"},\"jailbreak\":{\"threshold\":0.8,\"action\":\"off\"},
                 \"pii\":{\"action\":\"off\"},\"secrets_out\":\"off\"}}')
  ON CONFLICT (id) DO NOTHING"
echo "   waiting 35 s for the gateways to pick the tenant up (30 s refresh)"; sleep 35

echo "== $RPS req/s for $DUR s from a pod inside the cluster"
$K delete pod loadgen --ignore-not-found --wait=true >/dev/null
# The pod is labelled so the gateway's NetworkPolicy admits it, and carries
# the security context the namespace's restricted policy requires.
$K run loadgen --restart=Never --image=llmsec/gateway:dev --overrides="$(cat <<JSON
{"metadata":{"labels":{"llmsec/role":"loadgen"}},
 "spec":{"enableServiceLinks":false,
   "securityContext":{"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}},
   "containers":[{"name":"loadgen","image":"llmsec/gateway:dev",
     "command":["/usr/local/bin/loadgen","-url","http://gateway/v1/chat/completions","-key","sk-loadtest-local-only",
                "-rps","$RPS","-d","${DUR}s","-warmup","5s","-c","1024","-pii","0","-attack","0"],
     "securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}
JSON
)" >/dev/null

sample() {
  printf '%s  gateway %s (%s)  dispatcher %s  scorer %s  queue %s\n' "$(date +%T)" \
    "$($K get deploy gateway -o jsonpath='{.spec.replicas}')" \
    "$($K get hpa gateway --no-headers | awk '{print $3 $4}')" \
    "$($K get deploy dispatcher -o jsonpath='{.spec.replicas}')" \
    "$($K get deploy scorer -o jsonpath='{.spec.replicas}')" \
    "$($K exec deploy/redis -- redis-cli -n 1 llen llmsec.scores 2>/dev/null | tr -d '\r')"
}
end=$(( $(date +%s) + DUR + 150 ))
while (( $(date +%s) < end )); do sample; sleep 10; done

echo "== Load generator summary"
$K logs loadgen | python3 -c '
import json, sys
d = json.load(sys.stdin); t = d["ttft_ms"]
print("   %d requests at %.0f req/s, statuses %s, transport errors %d" % (d["requests"], d["achieved_rps"], d["status"], d["transport_errors"]))
print("   time to first token p50 %.0f ms, p95 %.0f ms, p99 %.0f ms" % (t["p50"], t["p95"], t["p99"]))'

echo "== Scaling decisions recorded by the cluster"
$K get events --sort-by=.lastTimestamp \
  -o custom-columns=TIME:.lastTimestamp,OBJECT:.involvedObject.name,REASON:.reason,MESSAGE:.message |
  grep -E "SuccessfulRescale|KEDAScaleTarget|(scorer|dispatcher) +ScalingReplicaSet" | cut -c1-170

cat <<'NOTE'

The scoring backlog this creates is far larger than three laptop-sized scorer
pods can drain quickly. To watch the scorers scale back in without waiting:
  kubectl --context kind-llmsec -n llmsec exec deploy/redis -- redis-cli -n 1 del llmsec.scores
KEDA returns them to 1 after the HPA's 5-minute stabilisation window.
NOTE
