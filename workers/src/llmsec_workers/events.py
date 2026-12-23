"""Pydantic model of the interaction event (docs/CONTRACTS.md section 3).

The model is deliberately tolerant of *additions* (unknown fields are ignored,
optional blocks have defaults) and strict about *identity* (`schema_version`,
`event_id`, `tenant_id`, `timestamp`): a producer may add a field without
breaking this consumer, but a record we cannot key or version is poison.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

Decision = Literal["allow", "redact", "flag", "block"]
SessionStateName = Literal["healthy", "degraded", "critical"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class Detections(_Model):
    injection_score: float = Field(default=0.0, ge=0.0, le=1.0)
    jailbreak_score: float = Field(default=0.0, ge=0.0, le=1.0)
    pii_entities: dict[str, int] = Field(default_factory=dict)
    heuristics: list[str] = Field(default_factory=list)
    secrets_masked: int = 0
    session_state: str = "healthy"
    detector_error: bool = False


class Usage(_Model):
    prompt_tokens: int = 0
    completion_tokens: int = 0


class Latency(_Model):
    total: float = 0.0
    guard: float = 0.0
    upstream_ttfb: float = 0.0
    upstream_total: float = 0.0


class Attempt(_Model):
    provider: str = ""
    outcome: str = ""
    status: int = 0


class InteractionEvent(_Model):
    # Literal[1], not int: a v2 event must fail validation and be dead-lettered
    # rather than be half-understood by v1 code.
    schema_version: Literal[1]
    event_id: UUID
    request_id: str = ""
    tenant_id: str = Field(min_length=1)
    session_id: str = ""
    # Naive timestamps are rejected: ordering turns across producers with
    # ambiguous zones would silently corrupt the out-of-order handling.
    timestamp: AwareDatetime
    model: str = ""
    provider: str = ""
    stream: bool = False
    decision: Decision
    block_reason: str = ""
    status_code: int = 0
    detections: Detections = Field(default_factory=Detections)
    prompt: str = ""
    context: list[str] = Field(default_factory=list)
    response: str = ""
    usage: Usage = Field(default_factory=Usage)
    latency_ms: Latency = Field(default_factory=Latency)
    attempts: list[Attempt] = Field(default_factory=list)

    @field_validator("timestamp")
    @classmethod
    def _to_utc(cls, v: datetime) -> datetime:
        # The gateway emits nanoseconds; pydantic truncates to microseconds,
        # which is also the precision of ClickHouse DateTime64(6).
        return v.astimezone(UTC)

    @property
    def has_response(self) -> bool:
        """Blocked requests never reached the model, so there is nothing to score."""
        return self.decision != "block" and bool(self.response.strip())

    @property
    def timestamp_us(self) -> int:
        """Event time as integer microseconds: exact, sortable, JSON-safe."""
        ts = self.timestamp
        return int(ts.timestamp()) * 1_000_000 + ts.microsecond
