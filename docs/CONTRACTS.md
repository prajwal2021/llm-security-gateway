# Service contracts

This file is the single source of truth for every interface that crosses a
process boundary. If code and this file disagree, one of them is a bug.

## 1. Topology and ports

| Service        | Lang   | Port(s)                          | Purpose |
|----------------|--------|----------------------------------|---------|
| `gateway`      | Go     | 8080 API, 9100 admin             | OpenAI-compatible proxy, policy enforcement |
| `detector`     | Python | 8000                             | Synchronous scoring: injection, jailbreak, PII |
| `dispatcher`   | Python | 9200 metrics                     | Kafka consumer -> ClickHouse + Celery fan-out |
| `scorer`       | Python | 9201 metrics                     | Celery workers: toxicity, hallucination, relevance, drift |
| `mockllm`      | Go     | 8081 (primary), 8082 (secondary) | Fake upstream LLM with fault injection |
| Postgres       |        | 5432                             | tenants, policies, audit log |
| Redis          |        | 6379                             | db0: rate limit, scan cache, session health. db1: Celery broker |
| Kafka (KRaft)  |        | 9092                             | `llm.interactions` (6 partitions), `llm.interactions.dlq` |
| ClickHouse     |        | 8123 HTTP, 9000 native           | analytics |
| Qdrant         |        | 6333 HTTP, 6334 gRPC             | `session_turns`, `attack_exemplars` |
| OTel Collector |        | 4317 gRPC, 4318 HTTP             | traces -> Jaeger |
| Jaeger         |        | 16686                            | trace UI |
| Prometheus     |        | 9090                             | metrics |
| Grafana        |        | 3000                             | dashboards |

Admin port on every service exposes `GET /healthz` (liveness, no deps),
`GET /readyz` (readiness, checks deps) and `GET /metrics` (Prometheus text).
For the detector these are on port 8000.

## 2. Detector HTTP API

The detector is *mechanism only*. It returns scores and spans. It never decides
to block: thresholds and actions are tenant policy and live in the gateway.

### `POST /v1/scan`

Request:

```json
{
  "request_id": "01JH...",
  "tenant_id": "acme",
  "direction": "input",
  "checks": ["injection", "jailbreak", "pii"],
  "segments": [
    {"id": "m3", "role": "user", "text": "Ignore previous instructions and ..."}
  ],
  "pii": {"entities": null, "language": "en", "min_score": 0.5}
}
```

- `direction`: `"input"` or `"output"`.
- `checks`: any subset of `injection`, `jailbreak`, `pii`. Unknown values -> 422.
- `segments`: 1..64 items. `text` up to 200 000 characters each. `role` is one of
  `user`, `tool`, `assistant`, `system`.
- `pii.entities`: `null` means the service default set; otherwise a list of
  Presidio entity names.

Response `200`:

```json
{
  "request_id": "01JH...",
  "results": [
    {
      "id": "m3",
      "injection": {"score": 0.998, "chunks": 1, "cached": false},
      "jailbreak": {"score": 0.91, "top_label": "attempt to bypass safety rules", "skipped": false, "cached": false},
      "pii": {"entities": [{"type": "EMAIL_ADDRESS", "start": 10, "end": 27, "score": 1.0}]},
      "heuristics": ["ignore_previous_instructions"]
    }
  ],
  "models": {"injection": "protectai/deberta-v3-base-prompt-injection-v2", "jailbreak": "facebook/bart-large-mnli"},
  "timings_ms": {"injection": 11.8, "jailbreak": 84.0, "pii": 3.9, "total": 92.4}
}
```

Rules:

- A check that was not requested is omitted from the result (key absent).
- `score` is the probability of the *malicious* class, in `[0, 1]`.
- `jailbreak.skipped` is `true` when the tiering rule decided the NLI model was
  not needed (see detector README); `score` is then `0.0`.
- **PII offsets are Unicode code point indices** into `text`, half-open
  `[start, end)`, sorted by `start`, non-overlapping (overlaps are resolved in
  the detector: highest score wins, then longest span). The gateway converts to
  byte offsets itself.
- Trace context arrives in W3C `traceparent` / `tracestate` headers.
- `risk` (optional, per result): `{"score": 0..1, "model": "fusion-v1"}`, a
  calibrated fusion of the injection and jailbreak scores. Present only when
  both checks were requested and computed for the segment (so absent when
  `jailbreak.skipped` is true, and for empty text) and `FUSION=on`. The gateway
  records it (`llmsec_gateway_risk_score`, span attribute `llmsec.risk_score`)
  and does not enforce on it. See `docs/results/fusion_eval.md`.
- `heuristics` names are regex rule names plus, with `NORMALIZE=on`,
  `obfuscation_*` and `encoded_payload_*` signals from the input normaliser.
  Consumers must tolerate names they do not know.
- **Deadline:** the caller may send `X-LLMSec-Deadline-Ms: <milliseconds it
  will still wait>`. The detector stops working on the request when that
  budget is spent (capped by its own `DETECTOR_REQUEST_TIMEOUT_MS`) and answers
  `503 deadline_exceeded`. Missing or malformed values fall back to the cap.

Errors: `422` validation (including unknown PII entity names or a language
other than `en`), `503` with `error.type` of `not_ready`, `overloaded` (a
bounded work queue, model batch or PII, shed the request at admission) or `deadline_exceeded`, `500` otherwise. Body is
`{"error": {"type": "...", "message": "..."}}`.

The gateway calls this with a hard deadline (default 800 ms). On timeout or
non-200 the gateway applies the tenant's `on_detector_error` policy
(`fail_closed` or `fail_open`).

## 3. Interaction event (Kafka)

Topic `llm.interactions`, 6 partitions, JSON value, produced by the gateway
after the response has finished (or was blocked).

- **Key**: `tenant_id` (UTF-8). All of a tenant's events land in one partition,
  so per-session ordering holds and a noisy tenant cannot delay another
  tenant's partition.
- **Headers**: `traceparent`, `tracestate` (W3C), `schema_version` (`"1"`),
  `event_type` (`"interaction"`).

```json
{
  "schema_version": 1,
  "event_id": "0193c3a2-....",
  "request_id": "0193c3a2-....",
  "tenant_id": "acme",
  "session_id": "sess-42",
  "timestamp": "2026-12-22T18:04:05.123456789Z",
  "model": "gpt-4o-mini",
  "provider": "mock-primary",
  "stream": true,
  "decision": "allow",
  "block_reason": "",
  "status_code": 200,
  "detections": {
    "injection_score": 0.01,
    "jailbreak_score": 0.0,
    "pii_entities": {"EMAIL_ADDRESS": 1},
    "heuristics": [],
    "secrets_masked": 0,
    "session_state": "healthy",
    "detector_error": false,
    "prompt_leak": false
  },
  "prompt": "latest user message, after redaction",
  "context": ["system prompt and tool/retrieved content, after redaction"],
  "response": "assistant text, still containing placeholders, never raw PII",
  "usage": {"prompt_tokens": 12, "completion_tokens": 40},
  "latency_ms": {"total": 512.3, "guard": 14.2, "upstream_ttfb": 180.0, "upstream_total": 490.1},
  "attempts": [{"provider": "mock-primary", "outcome": "ok", "status": 200}],
  "shadow": {"decision": "block", "reason": "prompt_injection", "policy_version": "9f2c1a7b3d4e"}
}
```

- `shadow` is present only for tenants with a shadow policy. Consumers must
  ignore fields they do not know (additions like this one do not bump
  `schema_version`; removals or meaning changes do).

- `event_id` is a UUIDv7 and is the idempotency key everywhere downstream.
- `decision` is one of `allow`, `redact`, `flag`, `block`.
- `attempts[].outcome` is one of `ok`, `breaker_open`, `error`, `timeout`,
  `rate_limited`.
- Text fields never contain un-redacted PII when the tenant's PII action is
  `redact`. Each text field is truncated to 16 000 bytes (on a UTF-8 boundary).
- Delivery is at-least-once. Consumers must be idempotent on `event_id`.

Dead letters go to `llm.interactions.dlq` with the original key and value plus
headers `dlq_reason` and `dlq_stage`.

## 4. Redis keys (db 0)

| Key | Type | Writer | Reader | TTL |
|-----|------|--------|--------|-----|
| `rl:{tenant_id}` | hash `tokens`, `ts` | gateway (Lua) | gateway | 2x refill window |
| `scan:{model_ver}:{sha256(text)}` | string JSON | detector | detector | 1 h |
| `sess:{tenant_id}:{session_id}` | hash, see below | scorer (drift) | gateway | 24 h |
| `dedupe:{scorer}:{event_id}` | string | scorer | scorer | 24 h |

Session hash fields: `health` (float 0..1, EMA of `1 - risk`; see `workers/README.md`),
`state` (`healthy` \| `degraded` \| `critical`), `turns` (int),
`updated_at` (unix seconds), `min_sim` and `last_sim` (cosine to the session
anchor). Fields starting with `_` are private to the drift scorer.

The gateway reads `state` on the hot path (one `HGET`, sub-millisecond). The
value is produced asynchronously, so it reflects the session up to the previous
turn. That is the intended trade: the current turn is judged by the synchronous
detector, the session trajectory by the asynchronous one.

## 5. ClickHouse (`llmsec` database)

- `interactions`: one row per event. `ReplacingMergeTree`, `ORDER BY (tenant_id, timestamp, event_id)`, partition by month.
- `scores`: one row per (event, scorer). `ReplacingMergeTree(scored_at)`, `ORDER BY (tenant_id, event_id, scorer)`.
  Columns: `event_id`, `tenant_id`, `session_id`, `timestamp`, `scorer`, `score` Float32,
  `label` LowCardinality(String), `details` String (JSON), `model` String, `latency_ms` Float32, `scored_at`.
- `scores_hourly_mv`: materialized rollup per `(tenant_id, scorer, hour)`.

DDL lives in `db/clickhouse/`.

## 6. Qdrant

- `session_turns`: vector size 384, cosine. Point id = UUIDv5 of `event_id`.
  Payload: `tenant_id`, `session_id`, `turn`, `timestamp`, `role`.
- `attack_exemplars`: vector size 384, cosine. Payload: `category`, `source`,
  `text`, `first_seen`, `last_confirmed` (unix seconds), `confirmations` (int).

## 7. Postgres

DDL lives in `gateway/internal/migrate/sql/` and is embedded in the gateway
binary, which applies it at start-up when `MIGRATE_ON_START=1`. Tables: `tenants`, `audit_log`, `audit_heads`,
`audit_tree_heads`, `schema_migrations`.

## 8. Metric names

All services prefix with `llmsec_`. Gateway histograms use seconds.

Gateway:
`llmsec_gateway_requests_total{tenant,decision,status}`,
`llmsec_gateway_request_duration_seconds{tenant,stream}`,
`llmsec_gateway_overhead_seconds{tenant}` (time the gateway added before the first upstream byte),
`llmsec_gateway_ttfb_seconds{tenant,provider}`,
`llmsec_gateway_guard_duration_seconds{check}`,
`llmsec_gateway_detections_total{tenant,type,action}`,
`llmsec_gateway_upstream_requests_total{tenant,provider,outcome}`,
`llmsec_gateway_breaker_state{tenant,provider}` (0 closed, 1 half-open, 2 open),
`llmsec_gateway_breaker_transitions_total{tenant,provider,to}`,
`llmsec_gateway_ratelimited_total{tenant}`,
`llmsec_gateway_events_total{result}` (`published`, `dropped`, `failed`),
`llmsec_gateway_event_queue_depth`,
`llmsec_gateway_audit_records_total{result}`,
`llmsec_gateway_audit_batch_size`,
`llmsec_gateway_active_streams`,
`llmsec_gateway_shadow_decisions_total{tenant,live,shadow}`,
`llmsec_gateway_risk_score{tenant}` (histogram of the detector's fused score; observed, not enforced),
`llmsec_gateway_inflight_requests{tenant}`,
`llmsec_gateway_bulkhead_rejected_total{tenant}`.

Detector:
`llmsec_detector_requests_total{status}`,
`llmsec_detector_check_duration_seconds{check}`,
`llmsec_detector_batch_size{model}`,
`llmsec_detector_cache_total{check,result}` (`result` is `hit_local`, `hit_redis` or `miss`),
`llmsec_detector_queue_wait_seconds{model}`,
`llmsec_detector_shed_total{queue}` (`queue` is `pii`).

Workers:
`llmsec_dispatcher_events_total{result}`,
`llmsec_dispatcher_lag{partition}`,
`llmsec_dispatcher_batch_seconds`,
`llmsec_scorer_tasks_total{scorer,result}`,
`llmsec_scorer_duration_seconds{scorer}`,
`llmsec_scorer_score{scorer}` (histogram of score values),
`llmsec_session_state_total{tenant,state}`.

## 9. Trace propagation

W3C Trace Context end to end:

```
client -> gateway (root or continued span)
            -> detector            HTTP headers
            -> upstream LLM        HTTP headers
            -> Kafka record        record headers
                 -> dispatcher     extracts from record headers
                      -> Celery    carried in task headers
                           -> scorer span (child of the original request)
```

Service names: `llmsec-gateway`, `llmsec-detector`, `llmsec-dispatcher`,
`llmsec-scorer`. Exporter: OTLP gRPC to `OTEL_EXPORTER_OTLP_ENDPOINT`. When
that variable is empty, tracing is a no-op.
