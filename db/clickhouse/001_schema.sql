CREATE DATABASE IF NOT EXISTS llmsec;

-- One row per gateway interaction. ReplacingMergeTree makes at-least-once
-- delivery safe: a redelivered event collapses onto the same sorting key.
CREATE TABLE IF NOT EXISTS llmsec.interactions
(
    event_id           UUID,
    request_id         String,
    tenant_id          LowCardinality(String),
    session_id         String,
    timestamp          DateTime64(6, 'UTC'),
    model              LowCardinality(String),
    provider           LowCardinality(String),
    stream             UInt8,
    decision           LowCardinality(String),
    block_reason       LowCardinality(String),
    status_code        UInt16,
    injection_score    Float32,
    jailbreak_score    Float32,
    pii_entity_count   UInt16,
    pii_entities       Map(LowCardinality(String), UInt16),
    heuristics         Array(LowCardinality(String)),
    secrets_masked     UInt16,
    session_state      LowCardinality(String),
    detector_error     UInt8,
    prompt             String CODEC(ZSTD(3)),
    response           String CODEC(ZSTD(3)),
    prompt_tokens      UInt32,
    completion_tokens  UInt32,
    latency_total_ms   Float32,
    latency_guard_ms   Float32,
    upstream_ttfb_ms   Float32,
    upstream_total_ms  Float32,
    attempts           UInt8,
    failed_over        UInt8,
    ingested_at        DateTime DEFAULT now()
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, timestamp, event_id)
TTL toDateTime(timestamp) + INTERVAL 90 DAY
SETTINGS index_granularity = 8192;

-- One row per (event, scorer). Scorers are retried, so the same key can be
-- written twice; the newest scored_at wins at merge time.
CREATE TABLE IF NOT EXISTS llmsec.scores
(
    event_id    UUID,
    tenant_id   LowCardinality(String),
    session_id  String,
    timestamp   DateTime64(6, 'UTC'),
    scorer      LowCardinality(String),
    score       Float32,
    label       LowCardinality(String),
    details     String CODEC(ZSTD(3)),
    model       LowCardinality(String),
    latency_ms  Float32,
    scored_at   DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(scored_at)
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, event_id, scorer)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;

-- Hourly rollup per tenant and scorer. Aggregate states keep quantiles
-- mergeable, so dashboards never scan raw rows.
CREATE TABLE IF NOT EXISTS llmsec.scores_hourly
(
    hour       DateTime('UTC'),
    tenant_id  LowCardinality(String),
    scorer     LowCardinality(String),
    n          AggregateFunction(count),
    avg_score  AggregateFunction(avg, Float32),
    q_score    AggregateFunction(quantiles(0.5, 0.95, 0.99), Float32)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (tenant_id, scorer, hour);

CREATE MATERIALIZED VIEW IF NOT EXISTS llmsec.scores_hourly_mv
TO llmsec.scores_hourly AS
SELECT
    toStartOfHour(timestamp) AS hour,
    tenant_id,
    scorer,
    countState() AS n,
    avgState(score) AS avg_score,
    quantilesState(0.5, 0.95, 0.99)(score) AS q_score
FROM llmsec.scores
GROUP BY hour, tenant_id, scorer;

CREATE TABLE IF NOT EXISTS llmsec.interactions_hourly
(
    hour            DateTime('UTC'),
    tenant_id       LowCardinality(String),
    decision        LowCardinality(String),
    n               AggregateFunction(count),
    q_latency       AggregateFunction(quantiles(0.5, 0.95, 0.99), Float32),
    q_guard         AggregateFunction(quantiles(0.5, 0.95, 0.99), Float32),
    prompt_tokens   AggregateFunction(sum, UInt32),
    completion_tokens AggregateFunction(sum, UInt32)
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (tenant_id, decision, hour);

CREATE MATERIALIZED VIEW IF NOT EXISTS llmsec.interactions_hourly_mv
TO llmsec.interactions_hourly AS
SELECT
    toStartOfHour(timestamp) AS hour,
    tenant_id,
    decision,
    countState() AS n,
    quantilesState(0.5, 0.95, 0.99)(latency_total_ms) AS q_latency,
    quantilesState(0.5, 0.95, 0.99)(latency_guard_ms) AS q_guard,
    sumState(prompt_tokens) AS prompt_tokens,
    sumState(completion_tokens) AS completion_tokens
FROM llmsec.interactions
GROUP BY hour, tenant_id, decision;
