"""Wire models for docs/CONTRACTS.md section 2.

Unknown request fields are ignored rather than rejected: the gateway and the
detector deploy independently, and a tolerant reader lets the gateway add a
field one release before the detector understands it.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .config import MAX_SEGMENTS, MAX_TEXT_CHARS

Check = Literal["injection", "jailbreak", "pii"]
Role = Literal["user", "tool", "assistant", "system"]


class Segment(BaseModel):
    id: Annotated[str, Field(min_length=1, max_length=128)]
    role: Role
    # pydantic measures str length in code points, the unit the contract uses.
    text: Annotated[str, Field(max_length=MAX_TEXT_CHARS)]


class PiiOptions(BaseModel):
    entities: list[Annotated[str, Field(min_length=1, max_length=64)]] | None = None
    language: Annotated[str, Field(min_length=2, max_length=8)] = "en"
    min_score: Annotated[float, Field(ge=0.0, le=1.0)] = 0.5


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    request_id: Annotated[str, Field(min_length=1, max_length=128)]
    tenant_id: Annotated[str, Field(min_length=1, max_length=128)]
    direction: Literal["input", "output"]
    checks: Annotated[list[Check], Field(max_length=8)]
    segments: Annotated[list[Segment], Field(min_length=1, max_length=MAX_SEGMENTS)]
    pii: PiiOptions = Field(default_factory=PiiOptions)


class InjectionResult(BaseModel):
    score: float
    chunks: int
    cached: bool


class JailbreakResult(BaseModel):
    score: float
    top_label: str
    skipped: bool
    cached: bool


class PiiEntity(BaseModel):
    type: str
    start: int
    end: int
    score: float


class PiiResult(BaseModel):
    entities: list[PiiEntity]


class RiskResult(BaseModel):
    # One calibrated probability from the learned fusion of both model scores,
    # the heuristics and a few structural features. `model` names the artifact.
    score: float
    model: str


class SegmentResult(BaseModel):
    id: str
    # None means "not requested"; the route serialises with exclude_none so the
    # key is absent, as the contract requires.
    injection: InjectionResult | None = None
    jailbreak: JailbreakResult | None = None
    pii: PiiResult | None = None
    heuristics: list[str]
    # Present only when both the injection and the jailbreak score were
    # requested and computed for this segment (and FUSION=on).
    risk: RiskResult | None = None


class ScanResponse(BaseModel):
    request_id: str
    results: list[SegmentResult]
    models: dict[str, str]
    timings_ms: dict[str, float]


class ErrorDetail(BaseModel):
    type: str
    message: str


class ErrorBody(BaseModel):
    error: ErrorDetail
