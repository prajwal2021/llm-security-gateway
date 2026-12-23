"""ClickHouse access: row mapping for `llmsec.interactions` and the thin
insert function both writers share.

Idempotency note. Both tables are ReplacingMergeTree keyed on the event id, so
a redelivered insert collapses onto the same sorting key at merge time. That
is *eventual*: until parts merge, duplicates are visible, so readers that need
exact counts must use FINAL or argMax(..., version). See README "Delivery
semantics" for what this means for the hourly materialized views.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from .config import Settings
from .events import InteractionEvent

Row = Sequence[Any]
InsertFn = Callable[[str, Sequence[str], Sequence[Row]], None]

INTERACTION_COLUMNS: tuple[str, ...] = (
    "event_id", "request_id", "tenant_id", "session_id", "timestamp", "model", "provider",
    "stream", "decision", "block_reason", "status_code", "injection_score", "jailbreak_score",
    "pii_entity_count", "pii_entities", "heuristics", "secrets_masked", "session_state",
    "detector_error", "prompt", "response", "prompt_tokens", "completion_tokens",
    "latency_total_ms", "latency_guard_ms", "upstream_ttfb_ms", "upstream_total_ms",
    "attempts", "failed_over",
)  # fmt: skip

SCORE_COLUMNS: tuple[str, ...] = (
    "event_id", "tenant_id", "session_id", "timestamp", "scorer", "score", "label",
    "details", "model", "latency_ms", "scored_at",
)  # fmt: skip

_U16 = 0xFFFF


def interaction_row(e: InteractionEvent) -> Row:
    """Flatten one event into the column order of `INTERACTION_COLUMNS`.

    `ingested_at` is left to its DEFAULT so that, of two copies of the same
    event, ReplacingMergeTree keeps the later insert.
    """
    d = e.detections
    pii = {k: min(int(v), _U16) for k, v in d.pii_entities.items()}
    # "Failed over" = some attempt went to a provider other than the one that
    # finally served (or failed) the request.
    failed_over = any(a.provider and a.provider != e.provider for a in e.attempts)
    return (
        e.event_id, e.request_id, e.tenant_id, e.session_id, e.timestamp, e.model, e.provider,
        int(e.stream), e.decision, e.block_reason, e.status_code, d.injection_score,
        d.jailbreak_score, min(sum(pii.values()), _U16), pii, list(d.heuristics),
        min(d.secrets_masked, _U16), d.session_state, int(d.detector_error), e.prompt, e.response,
        e.usage.prompt_tokens, e.usage.completion_tokens, e.latency_ms.total, e.latency_ms.guard,
        e.latency_ms.upstream_ttfb, e.latency_ms.upstream_total, min(len(e.attempts), 255),
        int(failed_over),
    )  # fmt: skip


def make_insert_fn(settings: Settings) -> InsertFn:
    """Build an insert function bound to a lazily created client.

    The client is created on first use so that importing the Celery app (for
    `celery inspect`, tests, the simulation) never opens a connection. A
    clickhouse-connect client must not run concurrent queries; each caller of
    this factory therefore owns its own client and uses it from one thread
    (the dispatcher loop, or the ScoreWriter's flusher thread).
    """
    import clickhouse_connect

    client: Any = None

    def insert(table: str, columns: Sequence[str], rows: Sequence[Row]) -> None:
        nonlocal client
        if client is None:
            client = clickhouse_connect.get_client(
                host=settings.clickhouse_host,
                port=settings.clickhouse_port,
                username=settings.clickhouse_user,
                password=settings.clickhouse_password,
                database=settings.clickhouse_database,
            )
        client.insert(table, list(rows), column_names=list(columns))

    return insert


class InteractionSink:
    """Batch insert of interaction rows (one INSERT per Kafka batch)."""

    def __init__(self, insert: InsertFn, table: str = "interactions") -> None:
        self._insert = insert
        self._table = table

    def insert(self, events: Sequence[InteractionEvent]) -> None:
        if events:
            self._insert(self._table, INTERACTION_COLUMNS, [interaction_row(e) for e in events])
