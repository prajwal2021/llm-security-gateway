from __future__ import annotations

import asyncio
import threading

import pytest

from llmsec_detector.batching import BatcherClosedError, MicroBatcher, QueueFullError, plan_batches


def make(fn, **kw) -> MicroBatcher[int, int]:
    options = {"max_batch": 4, "max_wait_ms": 20.0, "max_tokens": 10_000, "capacity": 64}
    options.update(kw)
    return MicroBatcher("test", fn, size_of=lambda item: abs(item), **options)


def test_plan_sorts_by_size_and_respects_both_limits() -> None:
    sizes = [500, 10, 12, 480, 11, 9]
    plan = plan_batches(sizes, max_batch=4, max_tokens=1000)
    # Ascending by size: 9, 10, 11, 12 fill a batch of four; 480 and 500 pair up.
    assert [[sizes[i] for i in batch] for batch in plan] == [[9, 10, 11, 12], [480, 500]]
    # 3 * 400 would exceed the 1000-token budget, so the third long item waits.
    assert [len(b) for b in plan_batches([400, 400, 400], max_batch=8, max_tokens=1000)] == [2, 1]
    # An item over the budget is still served, alone.
    assert plan_batches([5000], max_batch=8, max_tokens=1000) == [[0]]
    assert plan_batches([], max_batch=8, max_tokens=1000) == []


async def test_concurrent_requests_share_a_forward_pass() -> None:
    seen: list[list[int]] = []
    sizes: list[int] = []

    def fn(batch: list[int]) -> list[int]:
        seen.append(list(batch))
        return [x * 2 for x in batch]

    batcher = make(fn, on_batch=sizes.append)
    batcher.start()
    try:
        results = await asyncio.gather(*(batcher.submit_many([i]) for i in (3, 1, 2)))
    finally:
        await batcher.stop()
    assert results == [[6], [2], [4]]
    # One batch, sorted by size, even though three callers submitted separately.
    assert seen == [[1, 2, 3]]
    assert sizes == [3]


async def test_full_batch_does_not_wait_for_the_timer() -> None:
    batcher = make(lambda batch: batch, max_batch=2, max_wait_ms=5_000.0)
    batcher.start()
    try:
        async with asyncio.timeout(1.0):
            assert await batcher.submit_many([1, 2]) == [1, 2]
    finally:
        await batcher.stop()


async def test_lone_request_waits_at_most_max_wait() -> None:
    waits: list[float] = []
    batcher = make(lambda batch: batch, max_wait_ms=30.0, on_queue_wait=waits.append)
    batcher.start()
    try:
        assert await batcher.submit_many([7]) == [7]
    finally:
        await batcher.stop()
    assert 0.025 <= waits[0] < 0.5


async def test_results_return_to_the_right_caller_in_order() -> None:
    batcher = make(lambda batch: [x * 10 for x in batch], max_batch=3)
    batcher.start()
    try:
        a, b = await asyncio.gather(
            batcher.submit_many([5, 1, 9, 2, 8]), batcher.submit_many([4, 7, 3])
        )
    finally:
        await batcher.stop()
    assert a == [50, 10, 90, 20, 80]
    assert b == [40, 70, 30]


async def test_error_fails_only_the_batch_that_raised() -> None:
    def fn(batch: list[int]) -> list[int]:
        if any(x < 0 for x in batch):
            raise ValueError("poisoned batch")
        return batch

    # max_batch=1 puts every item in its own forward pass.
    batcher = make(fn, max_batch=1)
    batcher.start()
    try:
        good, bad, also_good = await asyncio.gather(
            batcher.submit_many([1]),
            batcher.submit_many([-2]),
            batcher.submit_many([3]),
            return_exceptions=True,
        )
        assert good == [1] and also_good == [3]
        assert isinstance(bad, ValueError)
        # The worker survived the exception.
        assert await batcher.submit_many([4]) == [4]
    finally:
        await batcher.stop()


async def test_wrong_result_count_is_an_error_not_a_misdelivery() -> None:
    batcher = make(lambda batch: batch[:-1])
    batcher.start()
    try:
        with pytest.raises(RuntimeError, match="returned 1 results for 2 items"):
            await batcher.submit_many([1, 2])
    finally:
        await batcher.stop()


async def test_full_queue_sheds_instead_of_queueing() -> None:
    entered, release = threading.Event(), threading.Event()

    def slow(batch: list[int]) -> list[int]:
        entered.set()
        release.wait(5.0)
        return batch

    batcher = make(slow, max_batch=1, max_wait_ms=0.0, capacity=2)
    batcher.start()
    try:
        running = asyncio.ensure_future(batcher.submit_many([1]))
        await asyncio.to_thread(entered.wait, 5.0)  # the forward pass is now in flight
        queued = asyncio.ensure_future(batcher.submit_many([2, 3]))
        await asyncio.sleep(0)
        assert batcher.depth == 2
        with pytest.raises(QueueFullError):
            await batcher.submit_many([4])
        release.set()
        assert await running == [1]
        assert await queued == [2, 3]
        # Capacity is back once the backlog drains.
        assert await batcher.submit_many([5]) == [5]
    finally:
        release.set()
        await batcher.stop()


async def test_cancelled_callers_are_not_scored() -> None:
    entered, release = threading.Event(), threading.Event()
    scored: list[int] = []

    def fn(batch: list[int]) -> list[int]:
        entered.set()
        release.wait(5.0)
        scored.extend(batch)
        return batch

    batcher = make(fn, max_batch=1, max_wait_ms=0.0)
    batcher.start()
    try:
        first = asyncio.ensure_future(batcher.submit_many([1]))
        await asyncio.to_thread(entered.wait, 5.0)
        abandoned = asyncio.ensure_future(batcher.submit_many([2]))
        await asyncio.sleep(0)
        abandoned.cancel()
        release.set()
        assert await first == [1]
        assert await batcher.submit_many([3]) == [3]
    finally:
        release.set()
        await batcher.stop()
    assert scored == [1, 3]


async def test_submit_after_stop_is_refused() -> None:
    batcher = make(lambda batch: batch)
    batcher.start()
    await batcher.stop()
    with pytest.raises(BatcherClosedError):
        await batcher.submit_many([1])
