"""Shared fakes. Nothing here needs Kafka, ClickHouse, Redis or Qdrant servers."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from typing import Any

# Must be set before `llmsec_workers.celery_app` is imported anywhere: the app
# reads its broker URL at import time.
os.environ["CELERY_BROKER_URL"] = "memory://"
os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] = ""

import numpy as np
import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from llmsec_workers.events import InteractionEvent

# A real SDK provider with an in-memory exporter, installed once per test
# process, so tests can assert span parentage instead of trusting no-op spans.
SPANS = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(SPANS))
trace.set_tracer_provider(_provider)


@pytest.fixture
def spans() -> InMemorySpanExporter:
    SPANS.clear()
    return SPANS


def event_dict(n: int = 1, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": 1,
        "event_id": f"0193c3a2-0000-7000-8000-{n:012d}",
        "request_id": f"req-{n}",
        "tenant_id": "acme",
        "session_id": "sess-1",
        "timestamp": f"2026-12-22T18:04:{n % 60:02d}.123456789Z",
        "model": "gpt-4o-mini",
        "provider": "mock-primary",
        "stream": True,
        "decision": "allow",
        "block_reason": "",
        "status_code": 200,
        "detections": {
            "injection_score": 0.01,
            "jailbreak_score": 0.0,
            "pii_entities": {"EMAIL_ADDRESS": 1},
            "heuristics": [],
            "secrets_masked": 0,
            "session_state": "healthy",
            "detector_error": False,
        },
        "prompt": f"question {n}",
        "context": ["some context"],
        "response": f"answer {n}",
        "usage": {"prompt_tokens": 12, "completion_tokens": 40},
        "latency_ms": {"total": 512.3, "guard": 14.2, "upstream_ttfb": 180.0, "upstream_total": 490.1},
        "attempts": [{"provider": "mock-primary", "outcome": "ok", "status": 200}],
    }
    base.update(over)
    return base


def make_event(n: int = 1, **over: Any) -> InteractionEvent:
    return InteractionEvent.model_validate(event_dict(n, **over))


class FakeMessage:
    """Quacks like confluent_kafka.Message for the methods the core uses."""

    def __init__(
        self,
        value: bytes | None,
        *,
        offset: int,
        partition: int = 0,
        key: bytes | None = b"acme",
        headers: list[tuple[str, bytes | None]] | None = None,
        topic: str = "llm.interactions",
    ) -> None:
        self._v, self._o, self._p, self._k, self._h, self._t = value, offset, partition, key, headers, topic

    def topic(self) -> str:
        return self._t

    def partition(self) -> int:
        return self._p

    def offset(self) -> int:
        return self._o

    def key(self) -> bytes | None:
        return self._k

    def value(self) -> bytes | None:
        return self._v

    def headers(self) -> list[tuple[str, bytes | None]] | None:
        return self._h


def message(n: int, offset: int, **kw: Any) -> FakeMessage:
    over = kw.pop("event", {})
    return FakeMessage(json.dumps(event_dict(n, **over)).encode(), offset=offset, **kw)


class StubEmbedder:
    """Deterministic unit vectors: explicit for known texts, hashed otherwise.

    Lets drift tests choose cosines exactly without loading a model.
    """

    name = "stub-embedder"

    def __init__(self, dim: int = 8, known: dict[str, Sequence[float]] | None = None) -> None:
        self.dim = dim
        self._known = {k: self._unit(np.asarray(v, dtype=np.float32)) for k, v in (known or {}).items()}

    @staticmethod
    def _unit(v: np.ndarray) -> np.ndarray:
        return (v / np.linalg.norm(v)).astype(np.float32)

    def embed(self, texts: Sequence[str]) -> np.ndarray:
        out = []
        for t in texts:
            if t in self._known:
                out.append(self._known[t])
            else:
                seed = int.from_bytes(hashlib.sha256(t.encode()).digest()[:8], "big")
                out.append(self._unit(np.random.default_rng(seed).normal(size=self.dim)))
        return np.stack(out).astype(np.float32)


def axis(i: int, dim: int = 8) -> np.ndarray:
    v = np.zeros(dim, dtype=np.float32)
    v[i] = 1.0
    return v
