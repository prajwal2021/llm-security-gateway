from __future__ import annotations

import json
import time
from collections.abc import Iterator, Sequence
from types import SimpleNamespace
from typing import Any

import fakeredis
import pytest
from pydantic import ValidationError

from llmsec_workers import tasks
from llmsec_workers.clickhouse import SCORE_COLUMNS
from llmsec_workers.config import Settings
from llmsec_workers.events import InteractionEvent
from llmsec_workers.score_writer import ScoreWriter
from llmsec_workers.scorers import ScoreResult, ScorerRegistry
from llmsec_workers.scorers.base import UnknownScorerError

from .conftest import event_dict


class FlakyScorer:
    """Fails `fail_times` times, then succeeds; counts calls."""

    name = "flaky"
    fail_times = 0
    calls = 0

    def applies(self, event: InteractionEvent) -> bool:
        return event.has_response

    def score(self, event: InteractionEvent) -> ScoreResult:
        type(self).calls += 1
        if type(self).calls <= type(self).fail_times:
            raise ConnectionError("model server hiccup")
        return ScoreResult(0.7, "high", "fake-model", {"n": 1})


class FakeDLQ:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.flushed = 0

    def send(self, key: Any, value: Any, headers: Any, reason: str, stage: str) -> None:
        self.sent.append({"key": key, "value": value, "reason": reason, "stage": stage})

    def flush(self) -> None:
        self.flushed += 1


class Inserted:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.fail = False

    def __call__(self, table: str, columns: Sequence[str], rows: Sequence[Any]) -> None:
        if self.fail:
            raise ConnectionError("clickhouse down")
        self.rows += [dict(zip(columns, r, strict=True)) for r in rows]


class RuntimeUnderTest(tasks.Runtime):
    """Runtime plus a handle on what was inserted (subclass gains a __dict__)."""

    inserted: Inserted


@pytest.fixture
def rt() -> Iterator[RuntimeUnderTest]:
    FlakyScorer.calls, FlakyScorer.fail_times = 0, 0
    reg = ScorerRegistry()
    reg.register(FlakyScorer)
    inserted = Inserted()
    runtime = RuntimeUnderTest(
        settings=Settings(task_max_retries=2),
        registry=reg,
        writer=ScoreWriter(inserted, max_batch=1, flush_interval_s=0.01),
        redis=fakeredis.FakeRedis(decode_responses=True),
        dlq=FakeDLQ(),
    )
    runtime.inserted = inserted
    tasks.set_runtime(runtime)
    yield runtime
    runtime.writer.close()
    tasks.set_runtime(None)


def test_success_writes_row_then_sets_dedupe_key(rt: Any) -> None:
    payload = event_dict(1)
    assert tasks.run_scorer(rt, "flaky", payload) == "ok"
    (row,) = rt.inserted.rows
    assert set(row) == set(SCORE_COLUMNS)
    assert str(row["event_id"]) == payload["event_id"] and row["scorer"] == "flaky"
    assert row["score"] == pytest.approx(0.7) and row["label"] == "high"
    assert json.loads(row["details"]) == {"n": 1} and row["model"] == "fake-model"
    key = f"dedupe:flaky:{payload['event_id']}"
    assert rt.redis.get(key) == "1"
    assert 0 < rt.redis.ttl(key) <= 86_400


def test_redelivered_task_is_a_no_op(rt: Any) -> None:
    payload = event_dict(1)
    assert tasks.run_scorer(rt, "flaky", payload) == "ok"
    assert tasks.run_scorer(rt, "flaky", payload) == "duplicate"
    assert FlakyScorer.calls == 1 and len(rt.inserted.rows) == 1
    # The key is per (scorer, event): another event is scored normally.
    assert tasks.run_scorer(rt, "flaky", event_dict(2)) == "ok"


def test_failed_write_leaves_no_dedupe_key_so_the_retry_runs(rt: Any) -> None:
    payload = event_dict(1)
    rt.inserted.fail = True
    with pytest.raises(ConnectionError):
        tasks.run_scorer(rt, "flaky", payload)
    assert rt.redis.keys("dedupe:*") == []
    rt.inserted.fail = False
    assert tasks.run_scorer(rt, "flaky", payload) == "ok"
    assert len(rt.inserted.rows) == 1


def test_not_applicable_and_non_retryable_errors(rt: Any) -> None:
    assert tasks.run_scorer(rt, "flaky", event_dict(1, decision="block", response="")) == "not_applicable"
    assert rt.inserted.rows == [] and rt.redis.keys("*") == []
    with pytest.raises(UnknownScorerError):
        tasks.run_scorer(rt, "does-not-exist", event_dict(1))
    with pytest.raises(ValidationError):
        tasks.run_scorer(rt, "flaky", {"schema_version": 1})


def test_task_retries_transient_failures_then_succeeds(rt: Any) -> None:
    FlakyScorer.fail_times = 2  # == task_max_retries: last allowed attempt succeeds
    tasks.score_event.apply(args=("flaky", event_dict(1)))
    assert FlakyScorer.calls == 3
    assert len(rt.inserted.rows) == 1 and rt.dlq.sent == []


def test_task_dead_letters_after_bounded_retries(rt: Any) -> None:
    FlakyScorer.fail_times = 99
    payload = event_dict(1)
    tasks.score_event.apply(args=("flaky", payload))
    assert FlakyScorer.calls == 3  # 1 + task_max_retries, then stop
    (dead,) = rt.dlq.sent
    assert dead["stage"] == "scorer:flaky" and dead["reason"] == "ConnectionError"
    assert dead["key"] == b"acme" and json.loads(dead["value"]) == payload
    assert rt.dlq.flushed == 1 and rt.inserted.rows == []
    assert rt.redis.keys("dedupe:*") == []  # a replay from the DLQ must be able to run


def test_task_dead_letters_bad_payload_immediately_without_leaking_it(rt: Any) -> None:
    bad = event_dict(1, schema_version=7, prompt="SECRET PROMPT")
    tasks.score_event.apply(args=("flaky", bad))
    (dead,) = rt.dlq.sent
    assert dead["reason"] == "schema: schema_version:literal_error"
    assert FlakyScorer.calls == 0

    tasks.score_event.apply(args=("nope", event_dict(2)))
    assert rt.dlq.sent[1]["reason"] == "UnknownScorerError"


def test_backoff_is_jittered_and_capped() -> None:
    assert all(0 <= tasks.backoff_s(0) <= 1 for _ in range(50))
    assert all(0 <= tasks.backoff_s(20) <= 60 for _ in range(50))


def test_trace_carrier_reads_both_header_layouts() -> None:
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    assert tasks.trace_carrier(SimpleNamespace(headers={"traceparent": tp})) == {"traceparent": tp}
    assert tasks.trace_carrier(SimpleNamespace(headers=None, traceparent=tp)) == {"traceparent": tp}
    assert tasks.trace_carrier(SimpleNamespace(headers=None)) == {}


def test_end_to_end_through_a_real_celery_worker_keeps_the_trace(rt: Any, spans: Any) -> None:
    """Publish via `enqueue_score` over the in-memory broker to a real worker
    thread: checks serialisation, header transport and span parentage."""
    from celery.contrib.testing.worker import start_worker

    from llmsec_workers.celery_app import app

    trace_id = "aaaabbbbccccddddeeeeffff00001111"
    carrier = {"traceparent": f"00-{trace_id}-1234567890abcdef-01"}
    event = InteractionEvent.model_validate(event_dict(9))
    with start_worker(app, pool="threads", concurrency=2, perform_ping_check=False, shutdown_timeout=10):
        tasks.enqueue_score("flaky", event, carrier)
        deadline = time.monotonic() + 10
        while not rt.inserted.rows and time.monotonic() < deadline:
            time.sleep(0.02)
    assert [str(r["event_id"]) for r in rt.inserted.rows] == [str(event.event_id)]
    score_spans = [s for s in spans.get_finished_spans() if s.name == "score flaky"]
    assert len(score_spans) == 1
    assert score_spans[0].context.trace_id == int(trace_id, 16)
    assert score_spans[0].parent.span_id == 0x1234567890ABCDEF
