from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import pytest

from llmsec_detector.cache import LruCache, ResultCache, text_digest


def always(_: Any) -> bool:
    return True


def make(redis_url: str = "", lru_size: int = 100) -> ResultCache:
    return ResultCache(
        lru_size=lru_size, redis_url=redis_url, ttl_seconds=3600, redis_timeout_ms=50
    )


class FakeRedis:
    """The three calls ResultCache makes, backed by a dict."""

    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.ttl: dict[str, int] = {}
        self.mget_calls = 0

    async def ping(self) -> bool:
        return True

    async def mget(self, keys: list[str]) -> list[str | None]:
        self.mget_calls += 1
        return [self.data.get(k) for k in keys]

    def pipeline(self, transaction: bool = True) -> FakeRedis:
        return self

    def set(self, key: str, value: str, ex: int) -> None:
        self.data[key] = value
        self.ttl[key] = ex

    async def execute(self) -> None:
        return None

    async def aclose(self) -> None:
        return None


def with_fake(fake: FakeRedis, lru_size: int = 100) -> ResultCache:
    cache = make(lru_size=lru_size)
    cache._redis = fake  # type: ignore[assignment]
    return cache


def test_lru_evicts_least_recently_used() -> None:
    lru: LruCache[int] = LruCache(2)
    lru.put("a", 1)
    lru.put("b", 2)
    assert lru.get("a") == 1  # refreshes "a"
    lru.put("c", 3)
    assert lru.get("b") is None
    assert lru.get("a") == 1 and lru.get("c") == 3
    assert len(lru) == 2


def test_lru_of_size_zero_stores_nothing() -> None:
    lru: LruCache[int] = LruCache(0)
    lru.put("a", 1)
    assert lru.get("a") is None


def test_digest_is_sha256_of_utf8_and_tolerates_lone_surrogates() -> None:
    assert text_digest("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert len(text_digest("bad \ud800 surrogate")) == 64


def test_key_format_matches_the_contract() -> None:
    assert ResultCache.key("inj-abc", "f" * 64) == "scan:inj-abc:" + "f" * 64


async def test_lru_only_when_redis_is_not_configured() -> None:
    cache = make()
    assert not cache.redis_configured
    digest = text_digest("hello")
    assert await cache.get_many("v1", [digest], always) == [(None, "miss")]
    cache.put_many("v1", {digest: {"score": 0.5}})
    assert await cache.get_many("v1", [digest], always) == [({"score": 0.5}, "hit_local")]
    # A different model version never sees the entry.
    assert await cache.get_many("v2", [digest], always) == [(None, "miss")]
    await cache.close()


async def test_redis_down_falls_back_without_raising_and_trips_the_breaker() -> None:
    # Port 1 on localhost refuses connections immediately.
    cache = make("redis://127.0.0.1:1/0")
    digest = text_digest("hello")

    started = time.perf_counter()
    assert await cache.get_many("v1", [digest], always) == [(None, "miss")]
    assert time.perf_counter() - started < 1.0

    cache.put_many("v1", {digest: {"score": 0.9}})
    await cache.flush_writes()
    assert await cache.get_many("v1", [digest], always) == [({"score": 0.9}, "hit_local")]

    # Breaker open: the next miss does not even try the network.
    assert not cache._redis_usable()
    await cache.close()


async def test_redis_tier_is_read_through_and_written_with_ttl() -> None:
    fake = FakeRedis()
    writer = with_fake(fake)
    digest = text_digest("shared")
    writer.put_many("v1", {digest: {"score": 0.7}})
    await writer.flush_writes()
    key = ResultCache.key("v1", digest)
    assert json.loads(fake.data[key]) == {"score": 0.7}
    assert fake.ttl[key] == 3600

    # A second replica with a cold LRU finds it in Redis, then serves it locally.
    reader = with_fake(fake)
    assert await reader.get_many("v1", [digest], always) == [({"score": 0.7}, "hit_redis")]
    calls = fake.mget_calls
    assert await reader.get_many("v1", [digest], always) == [({"score": 0.7}, "hit_local")]
    assert fake.mget_calls == calls


async def test_many_lookups_are_one_round_trip() -> None:
    fake = FakeRedis()
    cache = with_fake(fake)
    digests = [text_digest(str(i)) for i in range(20)]
    await cache.get_many("v1", digests, always)
    assert fake.mget_calls == 1


async def test_invalid_or_corrupt_redis_values_are_misses() -> None:
    fake = FakeRedis()
    cache = with_fake(fake)
    bad_json, wrong_shape = text_digest("a"), text_digest("b")
    fake.data[ResultCache.key("v1", bad_json)] = "{not json"
    fake.data[ResultCache.key("v1", wrong_shape)] = json.dumps({"score": 7})

    def valid(value: Any) -> bool:
        return isinstance(value, dict) and 0.0 <= value.get("score", -1) <= 1.0

    assert await cache.get_many("v1", [bad_json, wrong_shape], valid) == [
        (None, "miss"),
        (None, "miss"),
    ]


async def test_slow_redis_is_cut_off_by_the_timeout() -> None:
    class Hanging(FakeRedis):
        async def mget(self, keys: list[str]) -> list[str | None]:
            await asyncio.sleep(10)
            return []

    cache = with_fake(Hanging())
    started = time.perf_counter()
    assert await cache.get_many("v1", [text_digest("x")], always) == [(None, "miss")]
    assert time.perf_counter() - started < 0.5
    assert not cache._redis_usable()
    await cache.close()


async def test_breaker_closes_again_when_a_background_probe_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from llmsec_detector import cache as cache_module

    monkeypatch.setattr(cache_module, "_PROBE_INTERVAL_SECONDS", 0.01)

    class Flaky(FakeRedis):
        broken = True

        async def ping(self) -> bool:
            if self.broken:
                raise ConnectionError("down")
            return True

        async def mget(self, keys: list[str]) -> list[str | None]:
            if self.broken:
                raise ConnectionError("down")
            return await super().mget(keys)

    fake = Flaky()
    cache = with_fake(fake)
    digest = text_digest("x")
    assert await cache.get_many("v1", [digest], always) == [(None, "miss")]
    assert not cache._redis_usable()

    # While the breaker is open, requests do not touch Redis at all.
    await cache.get_many("v1", [digest], always)
    assert fake.mget_calls == 0

    fake.broken = False
    async with asyncio.timeout(2.0):
        while not cache._redis_usable():
            await asyncio.sleep(0.01)
    fake.data[ResultCache.key("v1", digest)] = json.dumps({"score": 0.1})
    assert await cache.get_many("v1", [digest], always) == [({"score": 0.1}, "hit_redis")]
    await cache.close()


async def test_connect_at_startup_reports_an_unreachable_redis_without_raising() -> None:
    cache = make("redis://127.0.0.1:1/0")
    await cache.connect()
    assert not cache._redis_usable()
    await cache.close()
