from __future__ import annotations

import threading
import time
from collections.abc import Sequence
from typing import Any

import pytest

from llmsec_workers.clickhouse import SCORE_COLUMNS
from llmsec_workers.score_writer import ScoreWriter, WriterClosedError


class FakeInsert:
    def __init__(self, fail: bool = False, delay_s: float = 0.0) -> None:
        self.batches: list[list[Any]] = []
        self.fail, self.delay_s = fail, delay_s
        self.columns: Sequence[str] = ()

    def __call__(self, table: str, columns: Sequence[str], rows: Sequence[Any]) -> None:
        time.sleep(self.delay_s)
        if self.fail:
            raise ConnectionError("clickhouse down")
        self.columns = columns
        self.batches.append(list(rows))


def test_flushes_when_batch_is_full_without_waiting_for_interval() -> None:
    ins = FakeInsert()
    w = ScoreWriter(ins, max_batch=3, flush_interval_s=60)
    futures = [w.submit((i,)) for i in range(3)]
    for f in futures:
        f.result(timeout=2)
    assert ins.batches == [[(0,), (1,), (2,)]] and ins.columns == SCORE_COLUMNS
    w.close()


def test_flushes_partial_batch_after_interval() -> None:
    ins = FakeInsert()
    w = ScoreWriter(ins, max_batch=100, flush_interval_s=0.05)
    started = time.monotonic()
    w.write(("a",), timeout_s=2)
    assert 0.04 <= time.monotonic() - started < 1.0
    assert ins.batches == [[("a",)]]
    w.close()


def test_close_flushes_pending_rows_and_rejects_new_ones() -> None:
    ins = FakeInsert()
    w = ScoreWriter(ins, max_batch=2, flush_interval_s=60)
    futures = [w.submit((i,)) for i in range(5)]
    w.close()
    assert all(f.done() and f.exception() is None for f in futures)
    assert [r for b in ins.batches for r in b] == [(i,) for i in range(5)]
    assert max(len(b) for b in ins.batches) <= 2
    with pytest.raises(WriterClosedError):
        w.submit(("late",))
    w.close()  # idempotent


def test_insert_failure_reaches_every_waiter_and_writer_keeps_working() -> None:
    ins = FakeInsert(fail=True)
    w = ScoreWriter(ins, max_batch=2, flush_interval_s=60)
    futures = [w.submit((i,)) for i in range(2)]
    for f in futures:
        with pytest.raises(ConnectionError):
            f.result(timeout=2)
    ins.fail = False
    w.submit(("x",))
    w.submit(("y",)).result(timeout=2)
    assert ins.batches == [[("x",), ("y",)]]
    w.close()


def test_concurrent_writers_share_flushes_and_lose_nothing() -> None:
    # A slow insert makes rows pile up behind it: the group-commit effect.
    ins = FakeInsert(delay_s=0.02)
    w = ScoreWriter(ins, max_batch=64, flush_interval_s=0.01)
    n_threads, per_thread = 16, 10
    errors: list[BaseException] = []

    def worker(t: int) -> None:
        try:
            for i in range(per_thread):
                w.write((t, i), timeout_s=10)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    w.close()

    rows = [r for b in ins.batches for r in b]
    assert not errors
    assert sorted(rows) == sorted((t, i) for t in range(n_threads) for i in range(per_thread))
    assert len(ins.batches) < len(rows) / 2  # batched, not one insert per row
    assert max(len(b) for b in ins.batches) <= n_threads  # one in-flight row per thread
