"""Builds and owns the long-lived objects: engines, batchers, pools, cache."""

from __future__ import annotations

import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from . import metrics
from .batching import MicroBatcher
from .cache import ResultCache
from .config import Settings
from .pii import PiiAnalyzer
from .scorers import InjectionEngine, InjectionScorer, JailbreakEngine, JailbreakScorer
from .service import Scanner

log = logging.getLogger(__name__)


@dataclass(slots=True)
class Engines:
    injection: InjectionEngine[Any]
    jailbreak: JailbreakEngine[Any]
    pii: PiiAnalyzer


def load_engines(settings: Settings) -> Engines:
    """Blocking: reads model weights from disk. Call from a worker thread."""
    if settings.stub:
        from .stub_engines import StubInjectionEngine, StubJailbreakEngine

        injection: InjectionEngine[Any] = StubInjectionEngine()
        jailbreak: JailbreakEngine[Any] = StubJailbreakEngine()
    else:
        # Imported here so stub mode works without the model stack's weights
        # and without this module's import-time cost.
        from .torch_engines import (
            TorchInjectionEngine,
            TorchJailbreakEngine,
            configure_torch,
            resolve_device,
        )

        configure_torch(settings.torch_threads)
        device = resolve_device(settings.device)
        injection = TorchInjectionEngine(settings.injection_model, device)
        jailbreak = TorchJailbreakEngine(
            settings.jailbreak_model, device, max_tokens=settings.jailbreak_max_tokens
        )
    pii = PiiAnalyzer.build(
        settings.pii_engine, settings.spacy_model, allow_regex_fallback=settings.stub
    )
    return Engines(injection, jailbreak, pii)


class Runtime:
    """Everything a request needs. Created inside the event loop."""

    def __init__(self, settings: Settings, engines: Engines) -> None:
        self.settings = settings
        # Tokenisation, hashing and regexes. Small: these are short tasks and
        # the tokenizers release the GIL.
        self._prep = ThreadPoolExecutor(max_workers=2, thread_name_prefix="prep")
        self._pii_pool = ThreadPoolExecutor(
            max_workers=settings.pii_workers, thread_name_prefix="pii"
        )
        self.cache = ResultCache(
            lru_size=settings.cache_lru_size,
            redis_url=settings.redis_url,
            ttl_seconds=settings.cache_ttl_seconds,
            redis_timeout_ms=settings.redis_timeout_ms,
        )
        self.batchers = {
            role: self._batcher(role, engine)
            for role, engine in (("injection", engines.injection), ("jailbreak", engines.jailbreak))
        }
        self.scanner = Scanner(
            settings,
            InjectionScorer(
                engines.injection,
                self.batchers["injection"],
                self._prep,
                window_tokens=settings.injection_window_tokens,
                overlap=settings.injection_window_overlap,
                max_windows=settings.injection_max_windows,
            ),
            JailbreakScorer(
                engines.jailbreak,
                self.batchers["jailbreak"],
                self._prep,
                max_tokens=settings.jailbreak_max_tokens,
            ),
            engines.pii,
            self.cache,
            self._prep,
            self._pii_pool,
        )

    def _batcher(self, role: str, engine: Any) -> MicroBatcher[Any, float]:
        return MicroBatcher(
            role,
            engine.forward,
            size_of=engine.size,
            max_batch=self.settings.batch_max_size,
            max_wait_ms=self.settings.batch_max_wait_ms,
            max_tokens=self.settings.batch_max_tokens,
            capacity=self.settings.batch_queue_size,
            on_batch=metrics.BATCH_SIZE.labels(model=role).observe,
            on_queue_wait=metrics.QUEUE_WAIT.labels(model=role).observe,
        )

    async def start(self) -> None:
        for batcher in self.batchers.values():
            batcher.start()
        await self.cache.connect()
        await self._warm_up()

    async def _warm_up(self) -> None:
        """Run each model once, short and at full width, before taking traffic.

        The first forward pass pays one-off costs (thread pool start, memory
        allocation at the largest shape, kernel compilation on MPS/CUDA). They
        belong to startup, behind /readyz, not to the first caller's 800 ms.
        Scorers are called directly so warm-up texts never enter the cache.
        """
        started = time.perf_counter()
        long_text = "The quick brown fox jumps over the lazy dog. " * 120
        scanner = self.scanner
        await asyncio.gather(
            scanner.injection.score("hello"),
            scanner.injection.score(long_text),
            scanner.jailbreak.score("hello"),
            scanner.jailbreak.score(long_text),
            asyncio.get_running_loop().run_in_executor(
                self._pii_pool,
                scanner.pii.analyze,
                "Jane Doe, jane@example.com",
                scanner.pii.default_entities,
                0.5,
            ),
        )
        log.info("warm_up_done", extra={"seconds": round(time.perf_counter() - started, 3)})

    async def close(self) -> None:
        for batcher in self.batchers.values():
            await batcher.stop()
        await self.cache.close()
        self._prep.shutdown(wait=False)
        self._pii_pool.shutdown(wait=False)
