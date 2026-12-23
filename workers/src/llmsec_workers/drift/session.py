"""Atomic session state in Redis (`sess:{tenant_id}:{session_id}`, db 0).

Two turns of one session can be scored at the same moment by different worker
threads or processes. The update is a read-modify-write (read anchor and
health, compute, write back), so without isolation one turn's effect would be
lost.

Optimistic locking (WATCH / MULTI / EXEC) is used rather than a Lua script
because the step needs a 384-dimensional dot product and the algorithm in
`maths.advance`; keeping that in Python means there is one implementation,
unit-tested as a pure function, instead of a second copy in Lua. Contention
is per session and a session rarely has more than one turn in flight, so
retries are rare; they are bounded so a pathological hot key surfaces as a
task retry instead of a spinning thread.
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from typing import Any

from redis import WatchError

from ..config import DriftParams
from .maths import Outcome, Turn, advance, decode, encode


class SessionContentionError(RuntimeError):
    """The optimistic transaction kept losing; the caller should retry later."""


def session_key(tenant_id: str, session_id: str) -> str:
    return f"sess:{tenant_id}:{session_id}"


def _text(v: Any) -> str:
    return v.decode("utf-8") if isinstance(v, bytes) else str(v)


class SessionStore:
    def __init__(
        self,
        redis: Any,
        params: DriftParams,
        clock: Callable[[], float] = time.time,
        max_attempts: int = 32,
    ) -> None:
        self._redis = redis
        self._params = params
        self._clock = clock
        self._max_attempts = max_attempts

    def apply_turn(self, tenant_id: str, session_id: str, turn: Turn) -> Outcome:
        key = session_key(tenant_id, session_id)
        for attempt in range(self._max_attempts):
            with self._redis.pipeline() as pipe:
                try:
                    pipe.watch(key)
                    raw = pipe.hgetall(key)  # immediate mode while WATCHing
                    snap = decode({_text(k): _text(v) for k, v in raw.items()})
                    new, outcome = advance(snap, turn, self._params)
                    if not outcome.applied:
                        return outcome
                    pipe.multi()
                    pipe.hset(key, mapping=encode(new, int(self._clock())))
                    # Sliding TTL: an active session never expires mid-flight,
                    # an abandoned one frees its ~3 kB after 24 h.
                    pipe.expire(key, self._params.session_ttl_s)
                    pipe.execute()  # raises WatchError if `key` changed since WATCH
                    return outcome
                except WatchError:
                    # Jittered so two losers do not collide again in lockstep.
                    time.sleep(random.uniform(0, 0.002 * (attempt + 1)))
        raise SessionContentionError(f"gave up updating {key} after {self._max_attempts} attempts")
