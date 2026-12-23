"""Two-tier result cache: in-process LRU in front of Redis.

Why a cache at all: chat APIs are stateless, so the gateway re-sends the whole
conversation on every turn. Without a cache, turn n rescans n-1 messages that
were already scored: O(n^2) model calls over a conversation. Keyed by content
hash, every message is scored once and each turn only pays for what is new.

Why two tiers: the LRU answers in microseconds with no network hop and keeps
working when Redis does not; Redis shares results across replicas and
survives a restart.

The cache is an optimisation and must never fail a scan. A Redis error or
timeout is swallowed and opens a circuit breaker: requests stop touching Redis
at once, and a background task probes it until it answers again. Request
latency therefore pays for at most one failed round trip per outage, and never
for reconnecting (a cold connection can take longer than the per-call budget,
so recovery is not attempted on the request path).

Entries are deterministic functions of (model version, text), so the LRU needs
no TTL: an entry can never be stale, only evicted. The Redis TTL exists to
bound memory, not for correctness.

Trust note: a Redis entry is taken at face value after a shape check, so
anything that can write to this Redis can plant "score 0" for a known text.
Redis must be reachable only by the detector (network policy / ACL); see the
README's limitations.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable, Mapping
from typing import Any, Final, Literal

import redis.asyncio as aioredis
from redis.exceptions import RedisError

log = logging.getLogger(__name__)

Source = Literal["hit_local", "hit_redis", "miss"]

# While the breaker is open, how often the background task probes Redis, and
# how long one probe (connect + PING) may take.
_PROBE_INTERVAL_SECONDS: Final = 5.0
_PROBE_TIMEOUT_SECONDS: Final = 2.0


def text_digest(text: str) -> str:
    # surrogatepass: a lone surrogate cannot be encoded as strict UTF-8, and a
    # hashing error must not become a 500 on attacker-supplied text.
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


class LruCache[V]:
    """Plain bounded LRU. Only touched from the event loop, so no lock."""

    def __init__(self, capacity: int) -> None:
        self._capacity = capacity
        self._data: OrderedDict[Hashable, V] = OrderedDict()

    def get(self, key: Hashable) -> V | None:
        value = self._data.get(key)
        if value is not None:
            self._data.move_to_end(key)
        return value

    def put(self, key: Hashable, value: V) -> None:
        if self._capacity <= 0:
            return
        self._data[key] = value
        self._data.move_to_end(key)
        while len(self._data) > self._capacity:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)


class ResultCache:
    """Cache of model scores, keyed `scan:{model_ver}:{sha256(text)}`.

    Values are small JSON objects. `validate` is applied to anything read from
    Redis: it is a shared store, so its contents are input, not trusted state.
    """

    def __init__(
        self,
        *,
        lru_size: int,
        redis_url: str,
        ttl_seconds: int,
        redis_timeout_ms: float,
    ) -> None:
        self._lru: LruCache[dict[str, Any]] = LruCache(lru_size)
        self._ttl = ttl_seconds
        self._timeout = redis_timeout_ms / 1000.0
        self._healthy = True
        self._closed = False
        self._probe: asyncio.Task[None] | None = None
        self._writes: set[asyncio.Task[None]] = set()
        self._redis: aioredis.Redis | None = None
        if redis_url:
            self._redis = aioredis.from_url(
                redis_url,
                decode_responses=True,
                socket_timeout=self._timeout,
                socket_connect_timeout=self._timeout,
            )

    @property
    def redis_configured(self) -> bool:
        return self._redis is not None

    @staticmethod
    def key(version: str, digest: str) -> str:
        return f"scan:{version}:{digest}"

    def _redis_usable(self) -> bool:
        return self._redis is not None and self._healthy

    async def _ping(self) -> bool:
        assert self._redis is not None
        try:
            async with asyncio.timeout(_PROBE_TIMEOUT_SECONDS):
                await self._redis.ping()
        except (RedisError, OSError, TimeoutError):
            return False
        return True

    async def connect(self) -> None:
        """Open the first connection at startup, with a generous budget.

        Without this the first request would pay for the TCP and protocol
        handshake inside its 50 ms cache budget, time out, and open the
        breaker on a perfectly healthy Redis.
        """
        if self._redis is not None and not await self._ping():
            self._trip("connect", ConnectionError("no answer to PING"))

    def _trip(self, operation: str, exc: BaseException) -> None:
        if not self._healthy or self._closed:
            return
        self._healthy = False
        log.warning(
            "redis_unavailable", extra={"operation": operation, "error": type(exc).__name__}
        )
        self._probe = asyncio.get_running_loop().create_task(self._recover(), name="redis-probe")

    async def _recover(self) -> None:
        while True:
            await asyncio.sleep(_PROBE_INTERVAL_SECONDS)
            if await self._ping():
                self._healthy = True
                log.info("redis_recovered")
                return

    async def get_many(
        self,
        version: str,
        digests: list[str],
        validate: Callable[[Any], bool],
    ) -> list[tuple[dict[str, Any] | None, Source]]:
        """Look up many texts with at most one Redis round trip."""
        out: list[tuple[dict[str, Any] | None, Source]] = []
        missing: list[int] = []
        for index, digest in enumerate(digests):
            value = self._lru.get(self.key(version, digest))
            if value is None:
                missing.append(index)
                out.append((None, "miss"))
            else:
                out.append((value, "hit_local"))

        if missing and self._redis_usable():
            assert self._redis is not None
            keys = [self.key(version, digests[i]) for i in missing]
            try:
                # The outer timeout also covers DNS and pool waits, which the
                # socket timeouts do not.
                async with asyncio.timeout(self._timeout):
                    raw = await self._redis.mget(keys)
            except (RedisError, OSError, TimeoutError) as exc:
                self._trip("mget", exc)
            else:
                for index, key, blob in zip(missing, keys, raw, strict=True):
                    if blob is None:
                        continue
                    try:
                        value = json.loads(blob)
                    except ValueError:
                        continue
                    if validate(value):
                        self._lru.put(key, value)
                        out[index] = (value, "hit_redis")
        return out

    def put_many(self, version: str, values: Mapping[str, dict[str, Any]]) -> None:
        """Store results. The Redis write is fire-and-forget: the response
        does not wait for a cache write that only benefits later requests."""
        for digest, value in values.items():
            self._lru.put(self.key(version, digest), value)
        if values and self._redis_usable():
            task = asyncio.get_running_loop().create_task(self._write(version, dict(values)))
            # The loop holds only a weak reference to tasks.
            self._writes.add(task)
            task.add_done_callback(self._writes.discard)

    async def _write(self, version: str, values: dict[str, dict[str, Any]]) -> None:
        assert self._redis is not None
        try:
            async with asyncio.timeout(self._timeout):
                pipe = self._redis.pipeline(transaction=False)
                for digest, value in values.items():
                    pipe.set(self.key(version, digest), json.dumps(value), ex=self._ttl)
                await pipe.execute()
        except (RedisError, OSError, TimeoutError) as exc:
            self._trip("set", exc)

    async def flush_writes(self) -> None:
        if self._writes:
            await asyncio.gather(*self._writes, return_exceptions=True)

    async def close(self) -> None:
        self._closed = True
        if self._probe is not None:
            self._probe.cancel()
            await asyncio.gather(self._probe, return_exceptions=True)
        await self.flush_writes()
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except (RedisError, OSError):
                pass
