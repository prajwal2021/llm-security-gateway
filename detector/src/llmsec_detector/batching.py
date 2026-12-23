"""Dynamic micro-batching: many concurrent requests, one forward pass.

One `MicroBatcher` owns one model. Callers enqueue items and await futures; a
single worker coroutine drains the queue, groups items into batches and runs
each batch on a dedicated thread.

Design decisions, and what each one buys:

* **One worker, one thread per model.** PyTorch already parallelises a forward
  pass across cores (intra-op threads). Running two forward passes of the same
  model at once only makes them fight for those cores. Serialising them and
  making each one wider is the whole point of batching.
* **Wait at most `max_wait` for company.** A lone request pays at most
  `max_wait` of extra latency; under load the queue is never empty, the wait
  is never taken, and batches fill on their own.
* **Sort by length, then cut.** A batch is padded to its longest member, so
  compute is `batch * longest`. When a backlog exists the worker drains up to
  `DRAIN_FACTOR * max_batch` items, sorts them by length and cuts batches from
  the sorted run, so short prompts are not padded out to a neighbour's 512
  tokens. Shortest batches run first, which is also shortest-job-first.
* **Token budget per batch.** `max_tokens` caps `batch * longest`, so sixteen
  full windows are not glued into one multi-second forward pass that blows
  every caller's deadline at once.
* **Bounded queue, fail fast.** The gateway gives the detector a hard deadline
  (800 ms by default). Work that waits longer than that is wasted twice: the
  caller has already given up, and the forward pass still delays everyone
  behind it. So admission is refused with `QueueFullError` (HTTP 503) once the
  backlog reaches `capacity`, and the gateway applies its `on_detector_error`
  policy immediately instead of after a timeout.
* **Skip abandoned work.** Items whose caller was cancelled (timeout,
  disconnect) are dropped when a batch is formed, not scored.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Final

# How many batches' worth of backlog the worker sorts together. Larger values
# pad less but let a long item be overtaken by more short ones.
DRAIN_FACTOR: Final = 4


class QueueFullError(RuntimeError):
    """The batcher's backlog is at capacity; the request was shed."""


class BatcherClosedError(RuntimeError):
    """Work was submitted to a batcher that is not running."""


@dataclass(slots=True)
class _Item[T, R]:
    payload: T
    size: int
    future: asyncio.Future[R]
    enqueued_at: float


def plan_batches(sizes: Sequence[int], max_batch: int, max_tokens: int) -> list[list[int]]:
    """Group item indices into batches. Pure, so the policy is unit-testable.

    Items are taken in ascending size order. A batch closes when it holds
    `max_batch` items or when adding the next item would push its padded size
    (`count * longest`) past `max_tokens`. An item larger than the budget still
    gets a batch of its own: refusing it would turn a tuning knob into an
    outage.
    """
    order = sorted(range(len(sizes)), key=sizes.__getitem__)
    batches: list[list[int]] = []
    current: list[int] = []
    for index in order:
        # Ascending order means the candidate is the longest item so far, so it
        # alone sets the padded width of the batch.
        if current and (
            len(current) >= max_batch or (len(current) + 1) * sizes[index] > max_tokens
        ):
            batches.append(current)
            current = []
        current.append(index)
    if current:
        batches.append(current)
    return batches


class MicroBatcher[T, R]:
    """Collects items from concurrent callers and runs them through `fn` in batches.

    `fn` receives a list of payloads and must return one result per payload, in
    order. It runs on this batcher's own thread, never on the event loop.
    """

    def __init__(
        self,
        name: str,
        fn: Callable[[list[T]], Sequence[R]],
        *,
        size_of: Callable[[T], int],
        max_batch: int,
        max_wait_ms: float,
        max_tokens: int,
        capacity: int,
        on_batch: Callable[[int], None] | None = None,
        on_queue_wait: Callable[[float], None] | None = None,
    ) -> None:
        if max_batch < 1 or capacity < 1:
            raise ValueError("max_batch and capacity must be positive")
        self.name = name
        self._fn = fn
        self._size_of = size_of
        self._max_batch = max_batch
        self._max_wait = max_wait_ms / 1000.0
        self._max_tokens = max_tokens
        self._capacity = capacity
        self._on_batch = on_batch
        self._on_queue_wait = on_queue_wait

        self._pending: deque[_Item[T, R]] = deque()
        self._wakeup = asyncio.Event()
        self._worker: asyncio.Task[None] | None = None
        self._closed = False
        # One thread: forward passes of one model are deliberately serialised.
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"infer-{name}")

    @property
    def depth(self) -> int:
        return len(self._pending)

    def start(self) -> None:
        if self._worker is None:
            self._worker = asyncio.get_running_loop().create_task(
                self._run(), name=f"batcher-{self.name}"
            )

    async def stop(self) -> None:
        """Refuse new work, finish what is queued, then release the thread."""
        self._closed = True
        self._wakeup.set()
        if self._worker is not None:
            await self._worker
            self._worker = None
        self._executor.shutdown(wait=True)

    async def submit_many(self, payloads: Sequence[T]) -> list[R]:
        """Enqueue `payloads` and wait for all of their results.

        Admission is all-or-nothing and is checked once per call: a request is
        shed if the backlog is already at capacity, otherwise all of its items
        are admitted. Checking per item would make a request with more items
        than `capacity` impossible to serve even on an idle service, so the
        real bound on the queue is `capacity` plus one request's worth.
        """
        if not payloads:
            return []
        if self._closed or self._worker is None:
            raise BatcherClosedError(self.name)
        if len(self._pending) >= self._capacity:
            raise QueueFullError(f"{self.name} queue is full ({len(self._pending)} items waiting)")

        loop = asyncio.get_running_loop()
        now = time.perf_counter()
        items = [
            _Item(payload, self._size_of(payload), loop.create_future(), now)
            for payload in payloads
        ]
        self._pending.extend(items)
        self._wakeup.set()
        try:
            return list(await asyncio.gather(*(item.future for item in items)))
        except BaseException:
            # One item failed or the caller was cancelled. Cancel the rest so
            # the worker skips them instead of scoring for nobody.
            for item in items:
                item.future.cancel()
            raise

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            if not self._pending:
                if self._closed:
                    return
                self._wakeup.clear()
                await self._wakeup.wait()
                continue

            # Something is queued. Give later arrivals up to `max_wait`
            # (measured from the oldest item) to join the first batch.
            deadline = self._pending[0].enqueued_at + self._max_wait
            while len(self._pending) < self._max_batch and not self._closed:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    break
                self._wakeup.clear()
                try:
                    await asyncio.wait_for(self._wakeup.wait(), timeout=remaining)
                except TimeoutError:
                    break

            drained: list[_Item[T, R]] = []
            while self._pending and len(drained) < self._max_batch * DRAIN_FACTOR:
                item = self._pending.popleft()
                if not item.future.done():
                    drained.append(item)

            plan = plan_batches([item.size for item in drained], self._max_batch, self._max_tokens)
            for indices in plan:
                # Re-check: a caller may have been cancelled while an earlier
                # batch of this drain was running.
                batch = [drained[i] for i in indices if not drained[i].future.done()]
                if batch:
                    await self._run_batch(loop, batch)

    async def _run_batch(self, loop: asyncio.AbstractEventLoop, batch: list[_Item[T, R]]) -> None:
        started = time.perf_counter()
        if self._on_batch is not None:
            self._on_batch(len(batch))
        if self._on_queue_wait is not None:
            for item in batch:
                self._on_queue_wait(started - item.enqueued_at)
        try:
            results = await loop.run_in_executor(
                self._executor, self._fn, [item.payload for item in batch]
            )
            if len(results) != len(batch):
                raise RuntimeError(
                    f"{self.name}: batch function returned {len(results)} results "
                    f"for {len(batch)} items"
                )
        except Exception as exc:  # noqa: BLE001 - delivered to the callers below
            # Only the items of this batch fail; the worker keeps serving.
            for item in batch:
                if not item.future.done():
                    item.future.set_exception(exc)
            return
        for item, result in zip(batch, results, strict=True):
            if not item.future.done():
                item.future.set_result(result)
