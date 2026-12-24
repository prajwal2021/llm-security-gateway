"""Prometheus metrics. Names are fixed by docs/CONTRACTS.md section 8.

Label values are small closed sets (check names, model roles, HTTP status),
never tenant ids or model repo names, so series cardinality is bounded by
construction.
"""

from __future__ import annotations

from prometheus_client import Counter, Histogram

# Spans a cache hit (well under 1 ms) to a shed-worthy multi-second scan.
_LATENCY_BUCKETS = (
    0.0005,
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

REQUESTS = Counter(
    "llmsec_detector_requests_total",
    "Scan requests by HTTP status.",
    ["status"],
)
CHECK_DURATION = Histogram(
    "llmsec_detector_check_duration_seconds",
    "Wall time of one check across all segments of a request.",
    ["check"],
    buckets=_LATENCY_BUCKETS,
)
BATCH_SIZE = Histogram(
    "llmsec_detector_batch_size",
    "Sequences per model forward pass.",
    ["model"],
    buckets=(1, 2, 4, 8, 16, 32, 64),
)
SHED = Counter(
    "llmsec_detector_shed_total",
    "Requests refused at admission because a work queue was full.",
    ["queue"],
)
CACHE = Counter(
    "llmsec_detector_cache_total",
    "Result cache lookups per segment: hit_local, hit_redis or miss.",
    ["check", "result"],
)
QUEUE_WAIT = Histogram(
    "llmsec_detector_queue_wait_seconds",
    "Time a sequence waited in the micro-batch queue before its forward pass.",
    ["model"],
    buckets=_LATENCY_BUCKETS,
)
