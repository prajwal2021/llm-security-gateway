from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from llmsec_workers.dispatcher.core import (
    RetryPolicy,
    TransientError,
    parse_event,
    process_batch,
)
from llmsec_workers.events import InteractionEvent
from llmsec_workers.scorers import registry

from .conftest import FakeMessage, message

NO_SLEEP = RetryPolicy(attempts=3, sleep=lambda _s: None)
ALL = ("toxicity", "hallucination", "relevance", "drift")


class Recorder:
    """Sink, enqueue and DLQ in one object, recording the global call order."""

    def __init__(self, sink_failures: int = 0, enqueue_failures: int = 0, dlq_failures: int = 0):
        self.calls: list[tuple[str, Any]] = []
        self.sink_failures, self.enqueue_failures, self.dlq_failures = (
            sink_failures, enqueue_failures, dlq_failures,
        )  # fmt: skip
        self.dead: list[dict[str, Any]] = []
        self.tasks: list[tuple[str, str, dict[str, str]]] = []
        self.rows: list[str] = []

    def insert(self, events: Sequence[InteractionEvent]) -> None:
        self.calls.append(("sink", len(events)))
        if self.sink_failures > 0:
            self.sink_failures -= 1
            raise ConnectionError("clickhouse down")
        self.rows += [str(e.event_id) for e in events]

    def __call__(self, scorer: str, event: InteractionEvent, carrier: dict[str, str]) -> None:
        self.calls.append(("enqueue", scorer))
        if self.enqueue_failures > 0:
            self.enqueue_failures -= 1
            raise ConnectionError("redis down")
        self.tasks.append((scorer, str(event.event_id), carrier))

    def send(self, key: Any, value: Any, headers: Any, reason: str, stage: str) -> None:
        self.calls.append(("dlq", reason))
        self.dead.append({"key": key, "value": value, "headers": headers, "reason": reason, "stage": stage})

    def flush(self) -> None:
        self.calls.append(("dlq_flush", None))
        if self.dlq_failures > 0:
            self.dlq_failures -= 1
            raise ConnectionError("kafka down")


def run(msgs: Sequence[FakeMessage], rec: Recorder, enabled: Sequence[str] = ALL) -> Any:
    return process_batch(
        msgs, sink=rec, enqueue=rec, dlq=rec,
        applicable=lambda e: registry.applicable(e, enabled), retry=NO_SLEEP,
    )  # fmt: skip


def test_happy_path_sinks_then_enqueues_and_reports_offsets() -> None:
    rec = Recorder()
    msgs = [message(1, 10), message(2, 11), message(3, 7, partition=3)]
    result = run(msgs, rec)

    assert result.ok == 3 and result.dead_lettered == 0
    assert result.offsets == {("llm.interactions", 0): 12, ("llm.interactions", 3): 8}
    # One batch insert, and it happens before any task is published.
    kinds = [c[0] for c in rec.calls]
    assert kinds.count("sink") == 1 and kinds.index("sink") < kinds.index("enqueue")
    # Each event has context, response and a session: all four scorers apply.
    assert result.tasks == 12 and {t[0] for t in rec.tasks} == set(ALL)


def test_blocked_event_only_gets_drift() -> None:
    rec = Recorder()
    run([message(1, 0, event={"decision": "block", "response": ""})], rec)
    assert [t[0] for t in rec.tasks] == ["drift"]


def test_no_context_means_no_hallucination_task_and_env_selects_scorers() -> None:
    rec = Recorder()
    run([message(1, 0, event={"context": []})], rec)
    assert {t[0] for t in rec.tasks} == {"toxicity", "relevance", "drift"}
    rec = Recorder()
    run([message(1, 0)], rec, enabled=("relevance",))
    assert [t[0] for t in rec.tasks] == ["relevance"]


def test_poison_records_go_to_dlq_and_are_committed_past() -> None:
    rec = Recorder()
    secret = "PROMPT TEXT THAT MUST NOT LEAK"
    msgs = [
        message(1, 0),
        FakeMessage(b"{not json", offset=1, headers=[("traceparent", b"00-aa-bb-01")]),
        message(2, 2, event={"schema_version": 2, "prompt": secret}),
        FakeMessage(None, offset=3),
        message(3, 4),
    ]
    result = run(msgs, rec)

    assert result.ok == 2 and result.dead_lettered == 3
    assert result.offsets == {("llm.interactions", 0): 5}  # past the poison ones too
    assert rec.rows == [
        str(parse_event(msgs[0].value()).event_id),
        str(parse_event(msgs[4].value()).event_id),
    ]
    assert [d["stage"] for d in rec.dead] == ["dispatcher"] * 3
    assert rec.dead[0]["value"] == b"{not json" and rec.dead[0]["key"] == b"acme"
    assert rec.dead[0]["headers"] == [("traceparent", b"00-aa-bb-01")]
    assert rec.dead[0]["reason"].startswith("bad json")
    assert rec.dead[1]["reason"] == "schema: schema_version:literal_error"
    assert all(secret not in d["reason"] for d in rec.dead)
    # DLQ is flushed (acknowledged) before the sink is touched.
    kinds = [c[0] for c in rec.calls]
    assert kinds.index("dlq_flush") < kinds.index("sink")


def test_transient_sink_failure_is_retried_then_succeeds() -> None:
    rec = Recorder(sink_failures=2)
    result = run([message(1, 0)], rec)
    assert result.ok == 1 and [c[0] for c in rec.calls].count("sink") == 3
    assert rec.dead == []


def test_persistent_sink_failure_raises_without_dlq_or_enqueue() -> None:
    rec = Recorder(sink_failures=99)
    with pytest.raises(TransientError):
        run([message(1, 0), message(2, 1)], rec)
    # The caller gets no offsets, so nothing can be committed; and an outage
    # must never turn good records into dead letters.
    assert rec.dead == [] and rec.tasks == []


def test_enqueue_failure_raises_and_retries_only_the_failed_task() -> None:
    rec = Recorder(enqueue_failures=1)
    result = run([message(1, 0)], rec, enabled=("toxicity", "relevance"))
    assert [t[0] for t in rec.tasks] == ["toxicity", "relevance"]  # no duplicate publish
    assert result.tasks == 2

    rec = Recorder(enqueue_failures=99)
    with pytest.raises(TransientError):
        run([message(1, 0)], rec)
    assert rec.dead == []


def test_dlq_failure_blocks_the_batch() -> None:
    rec = Recorder(dlq_failures=99)
    with pytest.raises(TransientError):
        run([FakeMessage(b"garbage", offset=0), message(1, 1)], rec)
    assert rec.rows == []  # never reached the sink, so nothing is half-done


def test_empty_batch_is_a_no_op() -> None:
    rec = Recorder()
    result = run([], rec)
    assert result.offsets == {} and result.ok == 0 and rec.tasks == []


def test_trace_context_flows_from_record_headers_to_task_headers(spans: Any) -> None:
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    parent = f"00-{trace_id}-00f067aa0ba902b7-01".encode()
    rec = Recorder()
    run(
        [message(1, 0, headers=[("traceparent", parent), ("schema_version", b"1")]), message(2, 1)],
        rec,
        enabled=("relevance",),
    )
    with_parent, without = rec.tasks[0][2], rec.tasks[1][2]
    # Same trace, but the parent is now the dispatcher's consumer span.
    assert with_parent["traceparent"].split("-")[1] == trace_id
    assert with_parent["traceparent"].split("-")[2] != "00f067aa0ba902b7"
    assert without["traceparent"].split("-")[1] != trace_id

    finished = {s.name: s for s in spans.get_finished_spans() if s.context.trace_id == int(trace_id, 16)}
    consumer = finished["llm.interactions process"]
    assert consumer.parent is not None and consumer.parent.span_id == 0x00F067AA0BA902B7
    assert len(consumer.links) == 1  # link to the batch span
    # Identifiers only; no text fields on the span.
    assert set(consumer.attributes) >= {"llmsec.event_id", "llmsec.tenant_id"}
    assert not any("question" in str(v) or "answer" in str(v) for v in consumer.attributes.values())


def test_retry_policy_backs_off_with_bounded_jitter() -> None:
    sleeps: list[float] = []
    policy = RetryPolicy(attempts=4, base_s=0.1, cap_s=0.3, sleep=sleeps.append)

    def boom() -> None:
        raise OSError("x")

    with pytest.raises(TransientError) as info:
        policy.run("thing", boom)
    assert isinstance(info.value.__cause__, OSError)
    assert len(sleeps) == 3 and all(0 <= s <= 0.3 for s in sleeps)
