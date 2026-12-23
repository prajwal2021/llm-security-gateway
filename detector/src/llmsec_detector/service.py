"""Request orchestration: which checks run, in what order, on which texts.

A request is reduced to its *unique* texts first (a conversation often repeats
a system prompt or a tool result), each check runs once per unique text, and
the results are fanned back out to segments. Checks run concurrently, except
in `gated` tiering where the jailbreak check waits for the injection scores
that decide whether it runs at all.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from concurrent.futures import Executor
from dataclasses import dataclass
from typing import Any

from opentelemetry import trace

from . import metrics
from .cache import LruCache, ResultCache, Source, text_digest
from .config import Settings
from .heuristics import run_heuristics
from .pii import PiiAnalyzer, Span
from .schemas import (
    InjectionResult,
    JailbreakResult,
    PiiEntity,
    PiiResult,
    ScanRequest,
    ScanResponse,
    SegmentResult,
)
from .scorers import InjectionScorer, JailbreakScorer

log = logging.getLogger(__name__)
tracer = trace.get_tracer("llmsec_detector")

# PII results are small, but each distinct (text, entity set, threshold) is its
# own entry, so this is kept well below the score cache.
_PII_LRU_SIZE = 4096


@dataclass(frozen=True, slots=True)
class _Injection:
    score: float
    chunks: int
    cached: bool


@dataclass(frozen=True, slots=True)
class _Jailbreak:
    score: float
    top_label: str
    skipped: bool
    cached: bool


_SKIPPED = _Jailbreak(0.0, "", skipped=True, cached=False)


def _valid_injection(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("score"), int | float)
        and 0.0 <= value["score"] <= 1.0
        and isinstance(value.get("chunks"), int)
        and value["chunks"] >= 1
    )


def _valid_jailbreak(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("score"), int | float)
        and 0.0 <= value["score"] <= 1.0
        and isinstance(value.get("top_label"), str)
    )


def _fingerprint_texts(texts: list[str]) -> list[tuple[str, list[str]]]:
    """Digest and heuristics per text; runs on the prep pool."""
    return [(text_digest(text), run_heuristics(text)) for text in texts]


def _count_cache(check: str, source: Source) -> None:
    metrics.CACHE.labels(check=check, result=source).inc()


class Scanner:
    def __init__(
        self,
        settings: Settings,
        injection: InjectionScorer,
        jailbreak: JailbreakScorer,
        pii: PiiAnalyzer,
        cache: ResultCache,
        prep: Executor,
        pii_pool: Executor,
    ) -> None:
        self._settings = settings
        self.injection = injection
        self.jailbreak = jailbreak
        self.pii = pii
        self.cache = cache
        self._prep = prep
        self._pii_pool = pii_pool
        self._pii_cache: LruCache[list[Span]] = LruCache(_PII_LRU_SIZE)
        self.model_names = {"injection": injection.engine.name, "jailbreak": jailbreak.engine.name}

    async def scan(self, request: ScanRequest) -> ScanResponse:
        started = time.perf_counter()
        loop = asyncio.get_running_loop()
        checks = set(request.checks)
        gated = self._settings.jailbreak_tiering == "gated"

        # Validated before any work so a bad PII option is a cheap 422.
        entities = (
            self.pii.resolve_entities(request.pii.entities, request.pii.language)
            if "pii" in checks
            else ()
        )

        # Python caches a str's hash, so de-duplicating by the text itself is
        # cheap; SHA-256 and the regexes then run once per unique text, off
        # the event loop.
        unique_texts = list(dict.fromkeys(segment.text for segment in request.segments))
        fingerprints = await loop.run_in_executor(self._prep, _fingerprint_texts, unique_texts)
        digest_of = {text: fp[0] for text, fp in zip(unique_texts, fingerprints, strict=True)}
        heuristics = {fp[0]: fp[1] for fp in fingerprints}
        # Whitespace-only texts have nothing to classify and skip the models.
        scorable = {digest_of[text]: text for text in unique_texts if text.strip()}

        timings: dict[str, float] = {}

        async def timed[T](check: str, stage: Callable[[], Awaitable[T]]) -> T:
            begin = time.perf_counter()
            try:
                return await stage()
            finally:
                elapsed = time.perf_counter() - begin
                timings[check] = round(elapsed * 1000.0, 3)
                metrics.CHECK_DURATION.labels(check=check).observe(elapsed)

        # The gate needs injection scores even if the caller did not ask for
        # them; they are computed (cheap model, usually cached) and not returned.
        need_injection = "injection" in checks or ("jailbreak" in checks and gated)
        injection_task: asyncio.Task[dict[str, _Injection]] | None = None
        jailbreak_task: asyncio.Task[dict[str, _Jailbreak]] | None = None
        pii_task: asyncio.Task[dict[str, list[Span]]] | None = None

        if need_injection:
            injection_task = loop.create_task(timed("injection", lambda: self._injection(scorable)))
        if "jailbreak" in checks:
            if gated:
                assert injection_task is not None
                gate_scores = injection_task

                async def gated_jailbreak() -> dict[str, _Jailbreak]:
                    scores = await gate_scores
                    return await timed(
                        "jailbreak",
                        lambda: self._jailbreak(scorable, self._gate(scores, heuristics)),
                    )

                jailbreak_task = loop.create_task(gated_jailbreak())
            else:
                jailbreak_task = loop.create_task(
                    timed("jailbreak", lambda: self._jailbreak(scorable, set(scorable)))
                )
        if "pii" in checks:
            pii_task = loop.create_task(
                timed("pii", lambda: self._pii(scorable, entities, request.pii.min_score))
            )

        tasks = [t for t in (injection_task, jailbreak_task, pii_task) if t is not None]
        try:
            await asyncio.gather(*tasks)
        except BaseException:
            # One check failed, or the request hit its deadline. The others
            # would only produce results nobody reads; cancelling them also
            # tells the batchers to drop their queued items.
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

        injection = injection_task.result() if injection_task else {}
        jailbreak = jailbreak_task.result() if jailbreak_task else {}
        pii = pii_task.result() if pii_task else {}

        results: list[SegmentResult] = []
        for segment in request.segments:
            digest = digest_of[segment.text]
            result = SegmentResult(id=segment.id, heuristics=heuristics[digest])
            if "injection" in checks:
                inj = injection.get(digest)
                result.injection = (
                    InjectionResult(score=round(inj.score, 6), chunks=inj.chunks, cached=inj.cached)
                    if inj
                    else InjectionResult(score=0.0, chunks=0, cached=False)
                )
            if "jailbreak" in checks:
                jb = jailbreak.get(digest, _SKIPPED)
                result.jailbreak = JailbreakResult(
                    score=round(jb.score, 6),
                    top_label=jb.top_label,
                    skipped=jb.skipped,
                    cached=jb.cached,
                )
            if "pii" in checks:
                result.pii = PiiResult(
                    entities=[
                        PiiEntity(type=s.type, start=s.start, end=s.end, score=round(s.score, 4))
                        for s in pii.get(digest, [])
                    ]
                )
            results.append(result)

        if "injection" not in checks:
            timings.pop("injection", None)
        timings["total"] = round((time.perf_counter() - started) * 1000.0, 3)

        # Ids, counts, scores and timings only. Never the text.
        log.info(
            "scan",
            extra={
                "request_id": request.request_id,
                "tenant_id": request.tenant_id,
                "direction": request.direction,
                "checks": sorted(checks),
                "segments": len(request.segments),
                "unique_segments": len(unique_texts),
                "chars": sum(len(s.text) for s in request.segments),
                "max_injection": max((r.score for r in injection.values()), default=None),
                "max_jailbreak": max((r.score for r in jailbreak.values()), default=None),
                "pii_entities": sum(len(v) for v in pii.values()),
                "heuristics": sorted({name for names in heuristics.values() for name in names}),
                "timings_ms": timings,
            },
        )
        return ScanResponse(
            request_id=request.request_id,
            results=results,
            models=self.model_names,
            timings_ms=timings,
        )

    def _gate(self, injection: dict[str, _Injection], heuristics: dict[str, list[str]]) -> set[str]:
        """The `gated` tiering rule: which texts get the expensive NLI model.

        Run it when the cheap classifier is not confident the text is safe, or
        when any regex fired. The gate is deliberately low: its job is only to
        skip the clearly-benign majority, not to make the decision.
        """
        threshold = self._settings.jailbreak_gate
        return {
            digest
            for digest, result in injection.items()
            if result.score >= threshold or heuristics[digest]
        }

    async def _injection(self, texts: dict[str, str]) -> dict[str, _Injection]:
        with tracer.start_as_current_span("detector.injection") as span:
            digests = list(texts)
            cached = await self.cache.get_many(self.injection.version, digests, _valid_injection)
            out: dict[str, _Injection] = {}
            misses: list[str] = []
            for digest, (value, source) in zip(digests, cached, strict=True):
                _count_cache("injection", source)
                if value is None:
                    misses.append(digest)
                else:
                    out[digest] = _Injection(float(value["score"]), value["chunks"], cached=True)

            scores = await asyncio.gather(*(self.injection.score(texts[d]) for d in misses))
            fresh = {
                d: {"score": s.score, "chunks": s.chunks}
                for d, s in zip(misses, scores, strict=True)
            }
            self.cache.put_many(self.injection.version, fresh)
            for digest, score in zip(misses, scores, strict=True):
                out[digest] = _Injection(score.score, score.chunks, cached=False)

            span.set_attribute("llmsec.segments", len(digests))
            span.set_attribute("llmsec.cache_hits", len(digests) - len(misses))
            span.set_attribute("llmsec.chunks", sum(r.chunks for r in out.values()))
            span.set_attribute(
                "llmsec.max_score", max((r.score for r in out.values()), default=0.0)
            )
            return out

    async def _jailbreak(self, texts: dict[str, str], selected: set[str]) -> dict[str, _Jailbreak]:
        with tracer.start_as_current_span("detector.jailbreak") as span:
            # Gate first, cache second: a skipped text stays skipped even if a
            # score for it happens to be cached, so the response depends only
            # on the request and the configuration, never on cache state.
            digests = [d for d in texts if d in selected]
            cached = await self.cache.get_many(self.jailbreak.version, digests, _valid_jailbreak)
            out: dict[str, _Jailbreak] = {}
            misses: list[str] = []
            for digest, (value, source) in zip(digests, cached, strict=True):
                _count_cache("jailbreak", source)
                if value is None:
                    misses.append(digest)
                else:
                    out[digest] = _Jailbreak(
                        float(value["score"]), value["top_label"], skipped=False, cached=True
                    )

            scores = await asyncio.gather(*(self.jailbreak.score(texts[d]) for d in misses))
            fresh = {
                d: {"score": s.score, "top_label": s.top_label}
                for d, s in zip(misses, scores, strict=True)
            }
            self.cache.put_many(self.jailbreak.version, fresh)
            for digest, score in zip(misses, scores, strict=True):
                out[digest] = _Jailbreak(score.score, score.top_label, skipped=False, cached=False)

            span.set_attribute("llmsec.segments", len(texts))
            span.set_attribute("llmsec.skipped", len(texts) - len(digests))
            span.set_attribute("llmsec.cache_hits", len(digests) - len(misses))
            span.set_attribute(
                "llmsec.max_score", max((r.score for r in out.values()), default=0.0)
            )
            return out

    async def _pii(
        self, texts: dict[str, str], entities: tuple[str, ...], min_score: float
    ) -> dict[str, list[Span]]:
        with tracer.start_as_current_span("detector.pii") as span:
            loop = asyncio.get_running_loop()
            out: dict[str, list[Span]] = {}
            pending: dict[str, asyncio.Future[list[Span]]] = {}
            for digest, text in texts.items():
                # PII results are cached in this process only and are never
                # written to Redis. An entry is "the text with this hash has a
                # US_SSN at 41..52": in a shared, persisted, replicated store
                # that is a map of where the sensitive data sits, readable by
                # anything with Redis access and usable as an oracle for
                # guessed texts. Scores carry no such information. Process
                # memory dies with the process and already holds the text.
                key = (digest, entities, min_score)
                hit = self._pii_cache.get(key)
                _count_cache("pii", "miss" if hit is None else "hit_local")
                if hit is None:
                    # Presidio is synchronous and CPU-bound (regex + spaCy);
                    # on the event loop it would stall every other request.
                    pending[digest] = loop.run_in_executor(
                        self._pii_pool, self.pii.analyze, text, entities, min_score
                    )
                else:
                    out[digest] = hit
            for digest, spans in zip(pending, await asyncio.gather(*pending.values()), strict=True):
                self._pii_cache.put((digest, entities, min_score), spans)
                out[digest] = spans

            span.set_attribute("llmsec.segments", len(texts))
            span.set_attribute("llmsec.cache_hits", len(texts) - len(pending))
            span.set_attribute("llmsec.pii.entities", sum(len(v) for v in out.values()))
            return out
