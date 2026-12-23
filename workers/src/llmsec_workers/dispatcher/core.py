"""Batch processing for the dispatcher, free of any Kafka client.

`process_batch` takes messages plus three collaborators (sink, enqueue, dead
letters) and returns the offsets that are now safe to commit, or raises
`TransientError`, in which case nothing may be committed. The consumer loop
in `__main__` is a thin shell around it, and the tests drive it with fakes.

Ordering and what a crash at each point does
--------------------------------------------
    1. validate          poison records are set aside
    2. dead-letter       poison -> DLQ topic, flushed (acked by the broker)
    3. sink              one batch INSERT into ClickHouse
    4. enqueue           one Celery task per (event, applicable scorer)
    5. commit            done by the caller, only if 1-4 all succeeded

Offsets are committed last, so the worst a crash can do is replay a batch;
delivery is at-least-once and every step tolerates the replay:

* crash after 2: the poison record is dead-lettered twice. The DLQ is for
  humans and replay tooling; a duplicate there is harmless.
* crash after 3: rows are inserted again; ReplacingMergeTree collapses them
  on (tenant_id, timestamp, event_id).
* crash after 4: tasks are enqueued again; each scorer no-ops on its
  `dedupe:{scorer}:{event_id}` key, and failing that, `scores` is a
  ReplacingMergeTree too.

Why sink before enqueue: a score row should never describe an interaction
ClickHouse has not got. If the insert fails nothing is enqueued, so the two
tables cannot diverge in that direction for longer than a retry.

Why commit-last instead of a transactional outbox or Kafka transactions:
ClickHouse and Redis cannot join a Kafka transaction, so "exactly once" here
can only mean at-least-once delivery plus idempotent effects. That is what
this is, stated plainly.

Poison versus transient
-----------------------
A record that cannot be parsed will never parse; retrying it blocks its
partition forever, so it goes to the DLQ and is committed past. A sink or
broker failure says nothing about the record; dead-lettering on it would
convert an outage into data loss. Those are retried with backoff and, when
the budget is spent, surface as `TransientError`: the loop rewinds and tries
again, lag grows, and the lag alert is what tells a human.
"""

from __future__ import annotations

import json
import logging
import random
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Protocol, TypeVar

from opentelemetry import trace
from opentelemetry.trace import Link, SpanKind
from pydantic import ValidationError

from ..dlq import DeadLetters, describe_validation_error
from ..events import InteractionEvent
from ..telemetry import carrier_from_kafka_headers, extract, inject

log = logging.getLogger(__name__)
tracer = trace.get_tracer("llmsec.dispatcher")

T = TypeVar("T")
DLQ_STAGE = "dispatcher"


class Message(Protocol):
    """The slice of confluent_kafka.Message the core needs."""

    def topic(self) -> str: ...
    def partition(self) -> int: ...
    def offset(self) -> int: ...
    def key(self) -> bytes | None: ...
    def value(self) -> bytes | None: ...
    def headers(self) -> list[tuple[str, bytes | None]] | None: ...


class Sink(Protocol):
    def insert(self, events: Sequence[InteractionEvent]) -> None: ...


class Enqueue(Protocol):
    def __call__(self, scorer: str, event: InteractionEvent, carrier: dict[str, str]) -> None: ...


class TransientError(RuntimeError):
    """A dependency stayed unavailable; the batch must be replayed, not committed."""


class PoisonError(ValueError):
    """The record can never be processed, whatever the state of the system."""


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    attempts: int = 5
    base_s: float = 0.2
    cap_s: float = 5.0
    sleep: Callable[[float], object] = time.sleep

    def run(self, what: str, fn: Callable[[], T]) -> T:
        """Call `fn` with capped exponential backoff and full jitter.

        Total worst-case wait (~11 s with defaults) stays far below
        max.poll.interval.ms, so a struggling dependency cannot get this
        consumer evicted from the group mid-batch.
        """
        for attempt in range(1, self.attempts + 1):
            try:
                return fn()
            except Exception as exc:
                if attempt == self.attempts:
                    raise TransientError(f"{what} failed after {attempt} attempts") from exc
                delay = random.uniform(0, min(self.cap_s, self.base_s * 2**attempt))
                log.warning(
                    "transient failure, retrying",
                    extra={"what": what, "attempt": attempt, "error": type(exc).__name__},
                )
                self.sleep(delay)
        raise AssertionError("unreachable")


@dataclass(slots=True)
class BatchResult:
    ok: int = 0
    dead_lettered: int = 0
    tasks: int = 0
    # (topic, partition) -> next offset to consume, i.e. what to commit.
    offsets: dict[tuple[str, int], int] = field(default_factory=dict)


def parse_event(value: bytes | None) -> InteractionEvent:
    if not value:
        raise PoisonError("empty value")
    try:
        doc = json.loads(value)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PoisonError(f"bad json: {type(exc).__name__}") from exc
    try:
        return InteractionEvent.model_validate(doc)
    except ValidationError as exc:
        raise PoisonError(describe_validation_error(exc)) from exc


def process_batch(
    messages: Sequence[Message],
    *,
    sink: Sink,
    enqueue: Enqueue,
    dlq: DeadLetters,
    applicable: Callable[[InteractionEvent], Sequence[str]],
    retry: RetryPolicy = RetryPolicy(),
) -> BatchResult:
    result = BatchResult()
    good: list[tuple[Message, InteractionEvent]] = []
    poison: list[tuple[Message, str]] = []

    for msg in messages:
        tp = (msg.topic(), msg.partition())
        result.offsets[tp] = max(result.offsets.get(tp, 0), msg.offset() + 1)
        try:
            good.append((msg, parse_event(msg.value())))
        except PoisonError as exc:
            poison.append((msg, str(exc)))

    with tracer.start_as_current_span(
        "dispatcher.batch", attributes={"messaging.batch.message_count": len(messages)}
    ) as batch_span:
        if poison:
            # Flushed before anything else: the commit at the end skips these
            # records for good, so the DLQ copy must be acknowledged first.
            def dead_letter() -> None:
                for msg, reason in poison:
                    dlq.send(msg.key(), msg.value(), msg.headers() or [], reason, DLQ_STAGE)
                dlq.flush()

            retry.run("dlq", dead_letter)
            result.dead_lettered = len(poison)
            for msg, reason in poison:
                log.warning(
                    "record dead-lettered",
                    extra={"partition": msg.partition(), "offset": msg.offset(), "reason": reason},
                )

        events = [event for _, event in good]
        retry.run("clickhouse", lambda: sink.insert(events))

        batch_link = Link(batch_span.get_span_context())
        for msg, event in good:
            carrier = carrier_from_kafka_headers(msg.headers())
            # Child of the gateway's span, so the scorer shows up in the trace
            # of the request it scores; linked to the batch span, which is
            # where the shared ClickHouse insert was timed.
            with tracer.start_as_current_span(
                "llm.interactions process",
                context=extract(carrier),
                kind=SpanKind.CONSUMER,
                links=[batch_link],
                attributes={
                    "messaging.system": "kafka",
                    "messaging.destination.name": msg.topic(),
                    "messaging.kafka.partition": msg.partition(),
                    "messaging.kafka.offset": msg.offset(),
                    "llmsec.event_id": str(event.event_id),
                    "llmsec.tenant_id": event.tenant_id,
                },
            ):
                # With tracing disabled inject() still forwards the upstream
                # ids (the no-op span adopts its parent's context).
                out = inject() or carrier
                for scorer in applicable(event):
                    # Retried per task: a blip half-way through the fan-out
                    # does not re-enqueue what was already sent.
                    retry.run("enqueue", lambda s=scorer, o=out, e=event: enqueue(s, e, o))  # type: ignore[misc]
                    result.tasks += 1
        result.ok = len(good)
    return result
