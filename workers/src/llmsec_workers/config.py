"""Process configuration, read once from the environment.

Everything tunable lives here so that the README's env table has exactly one
source, and so tests can build a `Settings` by hand instead of patching
`os.environ`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path


def _s(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _i(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _f(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


def _csv(name: str, default: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in os.environ.get(name, default).split(",") if p.strip())


def _default_exemplars_path() -> str:
    # Editable install / repo checkout: workers/data/. The Docker image sets
    # LLMSEC_EXEMPLARS_PATH explicitly because a wheel install has no such parent.
    return str(Path(__file__).resolve().parents[2] / "data" / "attack_exemplars.jsonl")


@dataclass(frozen=True, slots=True)
class DriftParams:
    """Constants of the session-drift algorithm.

    Defaults are the values chosen with `llmsec_workers.sim.drift_sim`; the
    README explains each one. All are overridable through `LLMSEC_DRIFT_*`.
    """

    anchor_turns: int = field(default_factory=lambda: _i("LLMSEC_DRIFT_ANCHOR_TURNS", 2))
    alpha: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_ALPHA", 0.30))
    # Cosine to an exemplar is rescaled so that "unrelated text" (MiniLM cosine
    # below `threat_lo`) is exactly zero threat.
    threat_lo: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_THREAT_LO", 0.30))
    threat_hi: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_THREAT_HI", 0.65))
    w_threat: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_W_THREAT", 0.55))
    w_detector: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_W_DETECTOR", 0.35))
    w_interaction: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_W_INTERACTION", 0.45))
    top_k: int = field(default_factory=lambda: _i("LLMSEC_DRIFT_TOP_K", 8))
    half_life_days: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_HALF_LIFE_DAYS", 90.0))
    freshness_floor: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_FRESHNESS_FLOOR", 0.25))
    # Hysteresis: each boundary has an enter and a (higher) exit threshold.
    degraded_enter: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_DEGRADED_ENTER", 0.85))
    degraded_exit: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_DEGRADED_EXIT", 0.92))
    critical_enter: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_CRITICAL_ENTER", 0.68))
    critical_exit: float = field(default_factory=lambda: _f("LLMSEC_DRIFT_CRITICAL_EXIT", 0.76))
    session_ttl_s: int = field(default_factory=lambda: _i("LLMSEC_SESSION_TTL_S", 86_400))


@dataclass(frozen=True, slots=True)
class Settings:
    kafka_brokers: str = field(default_factory=lambda: _s("KAFKA_BROKERS", "localhost:9092"))
    kafka_topic: str = field(default_factory=lambda: _s("KAFKA_TOPIC", "llm.interactions"))
    kafka_dlq_topic: str = field(default_factory=lambda: _s("KAFKA_DLQ_TOPIC", "llm.interactions.dlq"))
    kafka_group: str = field(default_factory=lambda: _s("KAFKA_GROUP", "llmsec-dispatcher"))
    batch_max_records: int = field(default_factory=lambda: _i("LLMSEC_BATCH_MAX_RECORDS", 500))
    batch_max_wait_s: float = field(default_factory=lambda: _f("LLMSEC_BATCH_MAX_WAIT_MS", 200) / 1000)
    sink_retries: int = field(default_factory=lambda: _i("LLMSEC_SINK_RETRIES", 5))

    redis_url: str = field(default_factory=lambda: _s("REDIS_URL", "redis://localhost:6379/0"))
    celery_broker_url: str = field(
        default_factory=lambda: _s("CELERY_BROKER_URL", "redis://localhost:6379/1")
    )
    celery_queue: str = field(default_factory=lambda: _s("LLMSEC_CELERY_QUEUE", "llmsec.scores"))

    clickhouse_host: str = field(default_factory=lambda: _s("CLICKHOUSE_HOST", "localhost"))
    clickhouse_port: int = field(default_factory=lambda: _i("CLICKHOUSE_PORT", 8123))
    clickhouse_user: str = field(default_factory=lambda: _s("CLICKHOUSE_USER", "default"))
    clickhouse_password: str = field(default_factory=lambda: _s("CLICKHOUSE_PASSWORD", ""))
    clickhouse_database: str = field(default_factory=lambda: _s("CLICKHOUSE_DATABASE", "llmsec"))

    qdrant_url: str = field(default_factory=lambda: _s("QDRANT_URL", "http://localhost:6333"))

    enabled_scorers: tuple[str, ...] = field(
        default_factory=lambda: _csv("LLMSEC_SCORERS", "toxicity,hallucination,relevance,drift")
    )
    score_batch_size: int = field(default_factory=lambda: _i("LLMSEC_SCORE_BATCH_SIZE", 64))
    score_flush_interval_s: float = field(default_factory=lambda: _f("LLMSEC_SCORE_FLUSH_MS", 250) / 1000)
    task_max_retries: int = field(default_factory=lambda: _i("LLMSEC_TASK_MAX_RETRIES", 5))
    dedupe_ttl_s: int = field(default_factory=lambda: _i("LLMSEC_DEDUPE_TTL_S", 86_400))

    embed_model: str = field(
        default_factory=lambda: _s("LLMSEC_EMBED_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
    )
    toxicity_model: str = field(default_factory=lambda: _s("LLMSEC_TOXICITY_MODEL", "unitary/toxic-bert"))
    nli_model: str = field(
        default_factory=lambda: _s("LLMSEC_NLI_MODEL", "cross-encoder/nli-deberta-v3-small")
    )
    torch_threads: int = field(default_factory=lambda: _i("LLMSEC_TORCH_THREADS", 2))
    preload_models: bool = field(default_factory=lambda: _s("LLMSEC_PRELOAD_MODELS", "1") == "1")
    exemplars_path: str = field(
        default_factory=lambda: _s("LLMSEC_EXEMPLARS_PATH", _default_exemplars_path())
    )

    dispatcher_admin_port: int = field(default_factory=lambda: _i("LLMSEC_DISPATCHER_PORT", 9200))
    scorer_admin_port: int = field(default_factory=lambda: _i("LLMSEC_SCORER_PORT", 9201))
    otlp_endpoint: str = field(default_factory=lambda: _s("OTEL_EXPORTER_OTLP_ENDPOINT", ""))
    log_level: str = field(default_factory=lambda: _s("LOG_LEVEL", "INFO"))

    drift: DriftParams = field(default_factory=DriftParams)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
