"""The scoring task: run one scorer on one event, exactly-once in effect.

Idempotency, in layers:

1. `dedupe:{scorer}:{event_id}` (Redis db 0, 24 h) is set only *after* the
   score row is durably in ClickHouse. A redelivered task that finds it does
   nothing. It is not a lock: two copies running at the same instant both
   proceed, which the next layers absorb.
2. Scorers with side effects make them idempotent on event_id themselves
   (drift: session update and Qdrant upsert).
3. `llmsec.scores` is a ReplacingMergeTree on (tenant_id, event_id, scorer):
   a duplicate row collapses, newest `scored_at` wins.

Failure handling: transient errors retry with exponential backoff and full
jitter, `LLMSEC_TASK_MAX_RETRIES` times; then, or immediately for errors that
cannot improve (malformed payload, unknown scorer), the event is written to
the Kafka DLQ with `dlq_stage=scorer:{name}` and the task ends.
"""

from __future__ import annotations

import json
import logging
import random
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from celery import Task
from opentelemetry import trace
from opentelemetry.trace import SpanKind
from pydantic import ValidationError

from .celery_app import app
from .clickhouse import Row, make_insert_fn
from .config import Settings, get_settings
from .dlq import DeadLetters, KafkaDeadLetters, describe_validation_error
from .events import InteractionEvent
from .metrics import SCORER_DURATION, SCORER_SCORE, SCORER_TASKS
from .score_writer import ScoreWriter
from .scorers import ScoreResult, ScorerRegistry, registry
from .scorers.base import UnknownScorerError
from .telemetry import extract

log = logging.getLogger(__name__)
tracer = trace.get_tracer("llmsec.scorer")

TASK_NAME = "llmsec.score_event"
NON_RETRYABLE: tuple[type[Exception], ...] = (ValidationError, UnknownScorerError)
_BACKOFF_BASE_S = 1.0
_BACKOFF_CAP_S = 60.0


@dataclass(slots=True)
class Runtime:
    """Everything a task touches, injectable so tests need no servers."""

    settings: Settings
    registry: ScorerRegistry
    writer: ScoreWriter
    redis: Any
    dlq: DeadLetters


_runtime: Runtime | None = None
_runtime_lock = threading.Lock()


def get_runtime() -> Runtime:
    global _runtime
    with _runtime_lock:
        if _runtime is None:
            import redis

            s = get_settings()
            _runtime = Runtime(
                settings=s,
                registry=registry,
                writer=ScoreWriter(
                    make_insert_fn(s),
                    max_batch=s.score_batch_size,
                    flush_interval_s=s.score_flush_interval_s,
                ),
                redis=redis.Redis.from_url(s.redis_url, decode_responses=True),
                dlq=KafkaDeadLetters(s.kafka_brokers, s.kafka_dlq_topic),
            )
        return _runtime


def set_runtime(runtime: Runtime | None) -> None:
    global _runtime
    with _runtime_lock:
        _runtime = runtime


def close_runtime() -> None:
    with _runtime_lock:
        if _runtime is not None:
            _runtime.writer.close()


def warm_up(runtime: Runtime) -> None:
    """Load every enabled scorer's model by scoring one synthetic event."""
    probe = InteractionEvent.model_validate(
        {
            "schema_version": 1,
            "event_id": "00000000-0000-7000-8000-000000000000",
            "tenant_id": "_warmup",
            "timestamp": datetime.now(UTC),
            "decision": "allow",
            "prompt": "What is the capital of France?",
            "context": ["Paris is the capital of France."],
            "response": "The capital of France is Paris.",
        }
    )
    for name in runtime.settings.enabled_scorers:
        scorer = runtime.registry.get(name)
        # The probe has no session_id, so the stateful drift scorer does not
        # apply to it; its only model is the embedder, which relevance loads.
        if scorer.applies(probe):
            scorer.score(probe)


def dedupe_key(scorer: str, event_id: object) -> str:
    return f"dedupe:{scorer}:{event_id}"


def score_row(
    event: InteractionEvent, scorer: str, result: ScoreResult, latency_ms: float, scored_at: datetime
) -> Row:
    return (
        event.event_id, event.tenant_id, event.session_id, event.timestamp, scorer,
        float(result.score), result.label, json.dumps(result.details, separators=(",", ":")),
        result.model, latency_ms, scored_at,
    )  # fmt: skip


def run_scorer(rt: Runtime, scorer_name: str, payload: dict[str, Any]) -> str:
    """Score one event; returns the outcome label used in metrics."""
    event = InteractionEvent.model_validate(payload)
    key = dedupe_key(scorer_name, event.event_id)
    if rt.redis.exists(key):
        return "duplicate"
    scorer = rt.registry.get(scorer_name)
    # Re-checked here although the dispatcher already asked: the two processes
    # can run different versions during a rolling deploy.
    if not scorer.applies(event):
        return "not_applicable"

    started = time.perf_counter()
    result = scorer.score(event)
    elapsed = time.perf_counter() - started

    # Blocks until the row's batch is inserted (group commit). Only then is
    # the dedupe key set: key-before-row would turn a failed insert into a
    # permanently missing score.
    rt.writer.write(score_row(event, scorer_name, result, elapsed * 1000, datetime.now(UTC)))
    rt.redis.set(key, "1", nx=True, ex=rt.settings.dedupe_ttl_s)

    SCORER_DURATION.labels(scorer=scorer_name).observe(elapsed)
    SCORER_SCORE.labels(scorer=scorer_name).observe(result.score)
    return "ok"


def backoff_s(retries: int) -> float:
    """Full jitter: uniform in [0, min(cap, base * 2^retries)].

    Jitter matters more than the exponent: when a dependency recovers, a
    fleet of tasks that all failed together must not all come back together.
    """
    return random.uniform(0, min(_BACKOFF_CAP_S, _BACKOFF_BASE_S * 2**retries))


def dead_letter(rt: Runtime, scorer_name: str, payload: dict[str, Any], exc: Exception) -> None:
    reason = describe_validation_error(exc) if isinstance(exc, ValidationError) else type(exc).__name__
    tenant = payload.get("tenant_id") if isinstance(payload, dict) else None
    rt.dlq.send(
        str(tenant).encode() if tenant else None,
        json.dumps(payload, separators=(",", ":")).encode(),
        [("schema_version", b"1"), ("event_type", b"interaction")],
        reason,
        f"scorer:{scorer_name}",
    )
    rt.dlq.flush()
    SCORER_TASKS.labels(scorer=scorer_name, result="dead_letter").inc()
    log.error("task dead-lettered", extra={"scorer": scorer_name, "reason": reason})


def trace_carrier(request: Any) -> dict[str, str]:
    """W3C headers of the current task.

    Celery's message protocol 2 flattens custom headers onto the request
    object, while eager mode keeps them under `request.headers`; read both.
    """
    nested = getattr(request, "headers", None) or {}
    out: dict[str, str] = {}
    for key in ("traceparent", "tracestate"):
        value = nested.get(key) or getattr(request, key, None)
        if isinstance(value, str) and value:
            out[key] = value
    return out


@app.task(bind=True, name=TASK_NAME, max_retries=None)
def score_event(self: Task, scorer_name: str, payload: dict[str, Any]) -> None:
    rt = get_runtime()
    with tracer.start_as_current_span(
        f"score {scorer_name}",
        context=extract(trace_carrier(self.request)),
        kind=SpanKind.CONSUMER,
        attributes={
            "llmsec.scorer": scorer_name,
            "llmsec.event_id": str(payload.get("event_id", "")),
            "llmsec.retries": self.request.retries,
        },
    ) as span:
        try:
            outcome = run_scorer(rt, scorer_name, payload)
        except NON_RETRYABLE as exc:
            dead_letter(rt, scorer_name, payload, exc)
            return
        except Exception as exc:
            span.record_exception(exc)
            if self.request.retries >= rt.settings.task_max_retries:
                dead_letter(rt, scorer_name, payload, exc)
                return
            SCORER_TASKS.labels(scorer=scorer_name, result="retry").inc()
            raise self.retry(exc=exc, countdown=backoff_s(self.request.retries)) from exc
        span.set_attribute("llmsec.outcome", outcome)
        SCORER_TASKS.labels(scorer=scorer_name, result=outcome).inc()


def enqueue_score(scorer: str, event: InteractionEvent, carrier: dict[str, str]) -> None:
    """Dispatcher side: publish one scoring task.

    The whole (already redacted) event travels in the message. Fetching it
    from ClickHouse in the worker instead would shrink Redis traffic, but
    would couple scoring to insert visibility and add a query per task.
    """
    score_event.apply_async(
        args=(scorer, event.model_dump(mode="json")),
        # Deterministic id: duplicates of a task are recognisable in logs and
        # in `celery inspect` (Celery itself does not dedupe on it).
        task_id=f"{scorer}:{event.event_id}",
        headers=carrier,
    )
