"""Dispatcher process: `python -m llmsec_workers.dispatcher`."""

from __future__ import annotations

import contextlib
import logging
import signal
import threading
import time
from collections.abc import Sequence
from typing import Any, cast

from confluent_kafka import Consumer, KafkaError, KafkaException, TopicPartition

from ..clickhouse import InteractionSink, make_insert_fn
from ..config import Settings, get_settings
from ..dlq import KafkaDeadLetters
from ..events import InteractionEvent
from ..logs import configure_logging
from ..metrics import (
    DISPATCHER_BATCH_SECONDS,
    DISPATCHER_EVENTS,
    DISPATCHER_LAG,
    start_admin_server,
)
from ..scorers import registry
from ..tasks import enqueue_score
from ..telemetry import configure_tracing
from .core import Message, RetryPolicy, TransientError, process_batch

log = logging.getLogger("llmsec.dispatcher")


def consumer_config(s: Settings) -> dict[str, Any]:
    return {
        "bootstrap.servers": s.kafka_brokers,
        "group.id": s.kafka_group,
        # Offsets are committed by hand, after the batch's side effects.
        "enable.auto.commit": False,
        "enable.auto.offset.store": False,
        # A brand-new group must not skip events produced before it started.
        "auto.offset.reset": "earliest",
        # Incremental rebalancing: adding or removing a dispatcher moves only
        # the partitions that have to move; the others keep consuming.
        "partition.assignment.strategy": "cooperative-sticky",
        "max.poll.interval.ms": 300_000,
        "session.timeout.ms": 45_000,
    }


def update_lag(consumer: Consumer) -> None:
    """Export high watermark minus position for each assigned partition.

    Uses the watermark cached from fetch responses (no broker round trip), so
    it is cheap enough to run after every batch.
    """
    for tp in consumer.position(consumer.assignment()):
        _, high = consumer.get_watermark_offsets(tp, cached=True)
        if tp.offset >= 0 and high >= 0:
            DISPATCHER_LAG.labels(partition=str(tp.partition)).set(max(0, high - tp.offset))


def rewind(consumer: Consumer, messages: list[Any]) -> None:
    """Seek each partition back to the first offset of a failed batch."""
    first: dict[tuple[str, int], int] = {}
    for m in messages:
        tp = (m.topic(), m.partition())
        first[tp] = min(first.get(tp, m.offset()), m.offset())
    for (topic, partition), offset in first.items():
        try:
            consumer.seek(TopicPartition(topic, partition, offset))
        except KafkaException:
            # Partition was revoked meanwhile: its new owner resumes from the
            # last committed offset, which is at or before this batch.
            log.info("rewind skipped, partition no longer assigned", extra={"partition": partition})


def run() -> None:
    s = get_settings()
    configure_logging(s.log_level)
    configure_tracing("llmsec-dispatcher", s.otlp_endpoint)

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    consumer = Consumer(consumer_config(s))
    assigned = threading.Event()

    def on_assign(_c: Consumer, parts: list[TopicPartition]) -> None:
        assigned.set()
        log.info("partitions assigned", extra={"partitions": [p.partition for p in parts]})

    def on_revoke(_c: Consumer, parts: list[TopicPartition]) -> None:
        # Rebalance callbacks run inside consume(), i.e. between batches, and
        # every finished batch is already committed, so there is nothing to
        # flush here. Only the exported gauges need dropping.
        for p in parts:
            with contextlib.suppress(KeyError):
                DISPATCHER_LAG.remove(str(p.partition))
        log.info("partitions revoked", extra={"partitions": [p.partition for p in parts]})

    consumer.subscribe([s.kafka_topic], on_assign=on_assign, on_revoke=on_revoke, on_lost=on_revoke)

    sink = InteractionSink(make_insert_fn(s))
    dlq = KafkaDeadLetters(s.kafka_brokers, s.kafka_dlq_topic)
    # stop.wait as the sleep: SIGTERM cuts backoff short, the batch then fails
    # fast, is not committed, and is replayed by whoever owns the partition next.
    retry = RetryPolicy(attempts=s.sink_retries, sleep=stop.wait)
    registry.discover()

    def applicable(event: InteractionEvent) -> list[str]:
        return registry.applicable(event, s.enabled_scorers)

    start_admin_server(s.dispatcher_admin_port, ready=assigned.is_set)
    log.info("dispatcher started", extra={"topic": s.kafka_topic, "scorers": s.enabled_scorers})

    # A heartbeat line at most every 30 s while there is traffic. Metrics are
    # the real interface, but a log line that says "events are flowing" is
    # what an operator checks first when a dashboard is not at hand.
    seen = {"events": 0, "dlq": 0, "tasks": 0}
    last_report = time.monotonic()

    try:
        while not stop.is_set():
            polled = consumer.consume(num_messages=s.batch_max_records, timeout=s.batch_max_wait_s)
            messages: list[Any] = []
            for m in polled:
                err = m.error()
                if err is None:
                    messages.append(m)
                elif err.code() != KafkaError._PARTITION_EOF:
                    if err.fatal():
                        raise KafkaException(err)
                    log.warning("consumer error", extra={"error": str(err)})
            if not messages:
                update_lag(consumer)
                continue

            started = time.perf_counter()
            try:
                # confluent's stubs make topic/partition/offset Optional
                # because an *error* message has none; those were filtered out.
                result = process_batch(
                    cast(Sequence[Message], messages), sink=sink, enqueue=enqueue_score, dlq=dlq,
                    applicable=applicable, retry=retry,
                )  # fmt: skip
            except TransientError as exc:
                DISPATCHER_EVENTS.labels(result="retry").inc(len(messages))
                log.error("batch failed, will replay", extra={"error": str(exc), "n": len(messages)})
                rewind(consumer, messages)
                stop.wait(1.0)
                continue

            # Synchronous: the batch is not "done" until the group coordinator
            # has the offsets. If the commit itself fails (e.g. the partition
            # moved in a rebalance) the batch is replayed by the new owner,
            # which every downstream write tolerates.
            try:
                consumer.commit(
                    offsets=[TopicPartition(t, p, o) for (t, p), o in result.offsets.items()],
                    asynchronous=False,
                )
            except KafkaException as exc:
                log.warning("commit failed; batch may be replayed", extra={"error": str(exc)})
            DISPATCHER_EVENTS.labels(result="ok").inc(result.ok)
            DISPATCHER_EVENTS.labels(result="dlq").inc(result.dead_lettered)
            DISPATCHER_BATCH_SECONDS.observe(time.perf_counter() - started)
            update_lag(consumer)
            seen["events"] += result.ok
            seen["dlq"] += result.dead_lettered
            seen["tasks"] += result.tasks
            if time.monotonic() - last_report >= 30:
                log.info("progress", extra=dict(seen))
                seen = dict.fromkeys(seen, 0)
                last_report = time.monotonic()
    finally:
        # close() leaves the group cleanly so partitions are reassigned at
        # once instead of after session.timeout.ms.
        consumer.close()
        log.info("dispatcher stopped")


if __name__ == "__main__":
    run()
