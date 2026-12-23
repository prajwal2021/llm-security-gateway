"""Batched, thread-safe writer for `llmsec.scores` with group-commit semantics.

Problem. ClickHouse wants few large inserts (every INSERT creates a part), but
each Celery task produces one row, and a task that returns is acknowledged. If
tasks merely appended to a buffer and returned, a crash would lose rows whose
tasks were already acked, and the dedupe key would then suppress the retry.

Solution: group commit, the same idea as a database WAL fsync. `write()`
blocks the calling worker thread until the batch containing its row has been
inserted (or the insert failed, in which case every waiter gets the exception
and its task retries). Worker threads that arrive while a flush is pending
share that flush, so batch size grows with load while durability-before-ack
is preserved. The price is up to `flush_interval` of added latency per task,
which is irrelevant for an asynchronous pipeline.

Batches are bounded by worker concurrency (each thread has at most one row in
flight). Across many worker processes, ClickHouse's server-side
`async_insert=1, wait_for_async_insert=1` gives the same guarantee with larger
merged batches; this class is the client-side version that needs no server
settings.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Sequence
from concurrent.futures import Future

from .clickhouse import SCORE_COLUMNS, InsertFn, Row


class WriterClosedError(RuntimeError):
    pass


class ScoreWriter:
    def __init__(
        self,
        insert: InsertFn,
        *,
        max_batch: int = 64,
        flush_interval_s: float = 0.25,
        table: str = "scores",
    ) -> None:
        self._insert = insert
        self._max_batch = max_batch
        self._interval = flush_interval_s
        self._table = table
        self._cond = threading.Condition()
        self._pending: list[tuple[Row, Future[None]]] = []
        self._oldest: float | None = None  # monotonic time the oldest pending row arrived
        self._closed = False
        self._thread = threading.Thread(target=self._run, name="score-writer", daemon=True)
        self._thread.start()

    def submit(self, row: Row) -> Future[None]:
        """Queue a row; the future resolves when its batch is durably inserted."""
        fut: Future[None] = Future()
        with self._cond:
            if self._closed:
                raise WriterClosedError("score writer is closed")
            self._pending.append((row, fut))
            if self._oldest is None:
                self._oldest = time.monotonic()
            # Wake the flusher: either the batch is full, or it must start
            # timing the interval for a batch that just became non-empty.
            self._cond.notify()
        return fut

    def write(self, row: Row, timeout_s: float = 30.0) -> None:
        """Queue a row and block until it is inserted. Raises on insert failure."""
        self.submit(row).result(timeout=timeout_s)

    def close(self) -> None:
        """Flush whatever is pending and stop. Safe to call more than once."""
        with self._cond:
            self._closed = True
            self._cond.notify()
        self._thread.join()

    def _run(self) -> None:
        while True:
            with self._cond:
                while not self._due():
                    self._cond.wait(self._wait_time())
                if not self._pending:  # closed and drained
                    return
                batch, self._pending = self._pending[: self._max_batch], self._pending[self._max_batch :]
                self._oldest = time.monotonic() if self._pending else None
            self._flush(batch)

    def _due(self) -> bool:
        if self._closed:
            return True
        if len(self._pending) >= self._max_batch:
            return True
        return self._oldest is not None and time.monotonic() - self._oldest >= self._interval

    def _wait_time(self) -> float | None:
        if self._oldest is None:
            return None  # nothing pending: sleep until a submit notifies
        return max(0.0, self._interval - (time.monotonic() - self._oldest))

    def _flush(self, batch: Sequence[tuple[Row, Future[None]]]) -> None:
        # The insert runs outside the lock so submitters are never blocked by
        # network I/O; they queue up for the next batch instead.
        try:
            self._insert(self._table, SCORE_COLUMNS, [row for row, _ in batch])
        except Exception as exc:
            for _, fut in batch:
                fut.set_exception(exc)
        else:
            for _, fut in batch:
                fut.set_result(None)
