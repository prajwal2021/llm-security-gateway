"""Runtime configuration, read once from the environment.

Everything tunable is an env var so the same image runs as a laptop stub, a CPU
pod or a GPU pod without a rebuild. Parsing is strict: a typo in an env var
should stop the process at boot, not silently fall back to a default.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

Tiering = Literal["always", "gated"]
PiiEngine = Literal["spacy", "regex"]

# Upper bounds from docs/CONTRACTS.md section 2. They live here (not only in
# the pydantic models) because queue sizing is derived from them.
MAX_SEGMENTS = 64
MAX_TEXT_CHARS = 200_000


class ConfigError(ValueError):
    """Raised at boot for an invalid environment."""


def _default_torch_threads() -> int:
    # A conservative default, not a measured optimum. Two models, spaCy and the
    # event loop share the box, so one forward pass should not claim every
    # core: half the logical cores, capped at four. The eval's thread sweep on
    # the development laptop showed no gain beyond one thread (see README,
    # "Device and threads"), so sweep this on the deployment hardware.
    return max(1, min(4, (os.cpu_count() or 2) // 2))


@dataclass(frozen=True, slots=True)
class Settings:
    host: str
    port: int
    stub: bool
    device: str
    torch_threads: int

    injection_model: str
    injection_window_tokens: int
    injection_window_overlap: int
    injection_max_windows: int

    jailbreak_model: str
    jailbreak_tiering: Tiering
    jailbreak_gate: float
    jailbreak_max_tokens: int

    normalize: bool
    fusion: bool

    batch_max_size: int
    batch_max_wait_ms: float
    batch_max_tokens: int
    batch_queue_size: int

    redis_url: str
    cache_ttl_seconds: int
    cache_lru_size: int
    redis_timeout_ms: float

    pii_engine: PiiEngine
    spacy_model: str
    pii_workers: int
    pii_queue_size: int
    gc_freeze: bool

    request_timeout_ms: float
    otlp_endpoint: str
    log_level: str

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env

        def s(name: str, default: str) -> str:
            return e.get(name, "").strip() or default

        def i(name: str, default: int, minimum: int = 1) -> int:
            raw = s(name, str(default))
            try:
                value = int(raw)
            except ValueError as exc:
                raise ConfigError(f"{name}={raw!r} is not an integer") from exc
            if value < minimum:
                raise ConfigError(f"{name}={value} must be >= {minimum}")
            return value

        def f(name: str, default: float, minimum: float = 0.0) -> float:
            raw = s(name, str(default))
            try:
                value = float(raw)
            except ValueError as exc:
                raise ConfigError(f"{name}={raw!r} is not a number") from exc
            if value < minimum:
                raise ConfigError(f"{name}={value} must be >= {minimum}")
            return value

        def switch(name: str, default: bool) -> bool:
            raw = s(name, "on" if default else "off").lower()
            if raw in {"on", "1", "true", "yes"}:
                return True
            if raw in {"off", "0", "false", "no"}:
                return False
            raise ConfigError(f"{name}={raw!r} must be on or off")

        def choice[T: str](name: str, default: T, allowed: tuple[T, ...]) -> T:
            raw = s(name, default).lower()
            for option in allowed:
                if raw == option:
                    return option
            raise ConfigError(f"{name}={raw!r} must be one of {', '.join(allowed)}")

        settings = cls(
            host=s("DETECTOR_HOST", "0.0.0.0"),
            port=i("DETECTOR_PORT", 8000),
            stub=s("DETECTOR_STUB", "0").lower() in {"1", "true", "yes"},
            device=choice("DETECTOR_DEVICE", "cpu", ("cpu", "mps", "cuda")),
            torch_threads=i("TORCH_NUM_THREADS", _default_torch_threads()),
            injection_model=s("INJECTION_MODEL", "protectai/deberta-v3-base-prompt-injection-v2"),
            injection_window_tokens=i("INJECTION_WINDOW_TOKENS", 512, minimum=16),
            injection_window_overlap=i("INJECTION_WINDOW_OVERLAP", 128, minimum=0),
            injection_max_windows=i("INJECTION_MAX_WINDOWS", 8),
            jailbreak_model=s("JAILBREAK_MODEL", "facebook/bart-large-mnli"),
            jailbreak_tiering=choice("JAILBREAK_TIERING", "always", ("always", "gated")),
            jailbreak_gate=f("JAILBREAK_GATE", 0.05),
            jailbreak_max_tokens=i("JAILBREAK_MAX_TOKENS", 256, minimum=16),
            normalize=switch("NORMALIZE", True),
            fusion=switch("FUSION", True),
            batch_max_size=i("BATCH_MAX_SIZE", 16),
            batch_max_wait_ms=f("BATCH_MAX_WAIT_MS", 5.0),
            batch_max_tokens=i("BATCH_MAX_TOKENS", 2048, minimum=16),
            batch_queue_size=i("BATCH_QUEUE_SIZE", 512),
            redis_url=s("REDIS_URL", ""),
            cache_ttl_seconds=i("CACHE_TTL_SECONDS", 3600),
            cache_lru_size=i("CACHE_LRU_SIZE", 20_000, minimum=0),
            redis_timeout_ms=f("REDIS_TIMEOUT_MS", 50.0, minimum=1.0),
            pii_engine=choice("PII_ENGINE", "spacy", ("spacy", "regex")),
            spacy_model=s("SPACY_MODEL", "en_core_web_sm"),
            pii_workers=i("PII_WORKERS", 2),
            pii_queue_size=i("PII_QUEUE_SIZE", 32),
            gc_freeze=switch("GC_FREEZE", True),
            request_timeout_ms=f("DETECTOR_REQUEST_TIMEOUT_MS", 5000.0, minimum=1.0),
            otlp_endpoint=s("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
            log_level=s("LOG_LEVEL", "INFO").upper(),
        )
        if settings.injection_window_overlap >= settings.injection_window_tokens - 2:
            raise ConfigError("INJECTION_WINDOW_OVERLAP must be smaller than the window body")
        if settings.jailbreak_gate > 1.0:
            raise ConfigError("JAILBREAK_GATE is a probability and must be <= 1")
        return settings
