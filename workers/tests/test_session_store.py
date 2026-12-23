from __future__ import annotations

import threading

import fakeredis
import pytest

from llmsec_workers.config import DriftParams
from llmsec_workers.drift.maths import Turn, ema, turn_risk
from llmsec_workers.drift.session import SessionContentionError, SessionStore, session_key

from .conftest import axis

P = DriftParams()
NOW = 1_766_426_645.9


def turn(i: int, threat: float = 0.0, ts_us: int | None = None) -> Turn:
    return Turn(f"e{i}", i * 1_000_000 if ts_us is None else ts_us, axis(0), threat, 0.0)


def test_writes_exactly_the_contract_hash_with_ttl() -> None:
    r = fakeredis.FakeRedis(decode_responses=True)
    store = SessionStore(r, P, clock=lambda: NOW)
    store.apply_turn("acme", "sess-42", turn(1))
    out = store.apply_turn("acme", "sess-42", turn(2, threat=1.0))

    key = "sess:acme:sess-42"
    assert session_key("acme", "sess-42") == key
    h = r.hgetall(key)
    assert {k for k in h if not k.startswith("_")} == {
        "health",
        "state",
        "turns",
        "updated_at",
        "min_sim",
        "last_sim",
    }
    assert h["turns"] == "2" and h["updated_at"] == "1766426645"
    assert h["state"] == out.state == "degraded"
    assert float(h["health"]) == pytest.approx(1 - P.alpha * P.w_threat)
    assert 0.0 <= float(h["min_sim"]) <= 1.0 and float(h["last_sim"]) == pytest.approx(1.0)
    # What the gateway does on its hot path:
    assert r.hget(key, "state") == "degraded"
    assert 86_000 < r.ttl(key) <= 86_400


def test_bytes_client_works_too() -> None:
    store = SessionStore(fakeredis.FakeRedis(decode_responses=False), P, clock=lambda: NOW)
    store.apply_turn("t", "s", turn(1))
    assert store.apply_turn("t", "s", turn(2)).turn == 2


def test_duplicate_event_does_not_touch_redis() -> None:
    r = fakeredis.FakeRedis(decode_responses=True)
    clock = [NOW]
    store = SessionStore(r, P, clock=lambda: clock[0])
    first = store.apply_turn("t", "s", turn(1, threat=1.0))
    clock[0] += 100
    again = store.apply_turn("t", "s", turn(1, threat=1.0))
    assert first.applied and not again.applied
    assert again.health == pytest.approx(first.health, abs=1e-6) and again.risk == pytest.approx(
        first.risk, abs=1e-6
    )
    h = r.hgetall("sess:t:s")
    assert h["turns"] == "1" and h["updated_at"] == str(int(NOW))


def test_concurrent_turns_of_one_session_are_all_applied() -> None:
    server = fakeredis.FakeServer()
    n = 48
    # Same event time and same risk for every turn, so the expected health
    # does not depend on which thread wins which race.
    risk = turn_risk(0.0, 0.2, 0.0, P)
    expected = 1.0
    for _ in range(n):
        expected = ema(expected, risk, P.alpha)

    barrier = threading.Barrier(8)
    errors: list[BaseException] = []

    def worker(k: int) -> None:
        store = SessionStore(fakeredis.FakeRedis(server=server, decode_responses=True), P, clock=lambda: NOW)
        try:
            barrier.wait()
            for i in range(k, n, 8):
                store.apply_turn("t", "s", turn(i, threat=0.2, ts_us=5))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    h = fakeredis.FakeRedis(server=server, decode_responses=True).hgetall("sess:t:s")
    assert int(h["turns"]) == n  # a lost update would leave fewer
    assert float(h["health"]) == pytest.approx(expected, abs=1e-4)


class Interloper:
    """Wraps a client; another writer touches the key right after each WATCH,
    `times` times, to force the optimistic transaction to fail."""

    def __init__(self, real: fakeredis.FakeRedis, other: fakeredis.FakeRedis, times: int) -> None:
        self._real, self._other, self.times = real, other, times

    def pipeline(self) -> object:
        pipe = self._real.pipeline()
        original_watch = pipe.watch

        def watch(key: str) -> object:
            result = original_watch(key)
            if self.times > 0:
                self.times -= 1
                self._other.hincrby(key, "_touched", 1)
            return result

        pipe.watch = watch  # type: ignore[method-assign]
        return pipe


def test_watch_conflict_is_retried_and_bounded() -> None:
    server = fakeredis.FakeServer()
    a = fakeredis.FakeRedis(server=server, decode_responses=True)
    b = fakeredis.FakeRedis(server=server, decode_responses=True)
    SessionStore(a, P, clock=lambda: NOW).apply_turn("t", "s", turn(1))

    flaky = Interloper(a, b, times=3)
    out = SessionStore(flaky, P, clock=lambda: NOW).apply_turn("t", "s", turn(2))
    assert out.applied and out.turn == 2 and flaky.times == 0
    assert a.hget("sess:t:s", "turns") == "2" and a.hget("sess:t:s", "_touched") == "3"

    always = Interloper(a, b, times=10**6)
    with pytest.raises(SessionContentionError):
        SessionStore(always, P, clock=lambda: NOW, max_attempts=4).apply_turn("t", "s", turn(3))
    assert a.hget("sess:t:s", "turns") == "2"  # nothing half-written


def test_out_of_order_turn_through_the_store() -> None:
    r = fakeredis.FakeRedis(decode_responses=True)
    store = SessionStore(r, P, clock=lambda: NOW)
    for i in (1, 2, 4, 5):
        store.apply_turn("t", "s", turn(i))
    late = store.apply_turn("t", "s", turn(3, threat=1.0))
    assert late.late_by == 2 and late.turn == 5
    expected = 1 - P.alpha * (1 - P.alpha) ** 2 * late.risk
    assert float(r.hget("sess:t:s", "health")) == pytest.approx(expected, abs=1e-6)
