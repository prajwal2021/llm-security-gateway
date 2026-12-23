"""Drift engine: one user turn in, one session-health update out."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from qdrant_client import QdrantClient

from ..config import DriftParams
from ..events import InteractionEvent
from ..models import Embedder, Vector
from .maths import Outcome, Turn, freshness, ramp
from .session import SessionStore
from .vectors import ExemplarStore, TurnStore, ensure_collections

_DAY_S = 86_400.0


@dataclass(frozen=True, slots=True)
class Threat:
    score: float  # ramp(cosine) * freshness of the winning exemplar, in [0, 1]
    exemplar_id: str
    category: str
    cosine: float
    freshness: float


@dataclass(frozen=True, slots=True)
class DriftResult:
    outcome: Outcome
    threat: Threat


class DriftEngine:
    def __init__(
        self,
        embedder: Embedder,
        redis: Any,
        qdrant: QdrantClient,
        params: DriftParams,
        clock: Callable[[], float] = time.time,
    ) -> None:
        ensure_collections(qdrant, embedder.dim)
        self._embedder = embedder
        self._params = params
        self._clock = clock
        self.exemplars = ExemplarStore(qdrant, embedder)
        self._turns = TurnStore(qdrant)
        self._sessions = SessionStore(redis, params, clock)

    def threat(self, vector: Vector) -> Threat:
        """Proximity to known attacks, discounted by how stale each one is.

        Freshness multiplies the *ramped* similarity, not the raw cosine.
        Scaling the cosine first was tried and behaves badly: typical
        paraphrase matches sit at cosine 0.45-0.6, just above `threat_lo`,
        so a 30 % discount pushed them under the ramp's zero point and a
        mildly aged index detected nothing at all. Applied after the ramp,
        decay is proportional: an exemplar at freshness 0.5 counts half.

        Freshness is applied after retrieval, to the top-k by raw cosine. A
        fresh exemplar ranked below k stale ones would be missed; k is kept
        comfortably above 1 to make that unlikely, and the exact alternative
        (score every exemplar) is affordable only for small sets.
        """
        p, now = self._params, self._clock()
        best = Threat(0.0, "", "", 0.0, 1.0)
        for hit in self.exemplars.nearest(vector, p.top_k):
            age_days = (now - hit.exemplar.last_confirmed) / _DAY_S
            fresh = freshness(age_days, p.half_life_days, p.freshness_floor)
            score = ramp(hit.cosine, p.threat_lo, p.threat_hi) * fresh
            if score > best.score:
                best = Threat(score, hit.exemplar.id, hit.exemplar.category, hit.cosine, fresh)
        return best

    def process(self, event: InteractionEvent) -> DriftResult:
        return self.process_embedding(event, self._embedder.embed([event.prompt])[0])

    def process_embedding(self, event: InteractionEvent, vector: Vector) -> DriftResult:
        """Score a turn whose embedding is already known.

        Order of side effects: the session update first (it is idempotent on
        event_id and yields the turn number), then the Qdrant upsert (also
        idempotent, point id derived from event_id). A crash between them is
        repaired by the task retry: the session update becomes a no-op and
        the upsert runs.
        """
        threat = self.threat(vector)
        d = event.detections
        outcome = self._sessions.apply_turn(
            event.tenant_id,
            event.session_id,
            Turn(
                event_id=str(event.event_id),
                ts_us=event.timestamp_us,
                embedding=vector,
                threat=threat.score,
                detector=max(d.injection_score, d.jailbreak_score),
            ),
        )
        self._turns.upsert(event, outcome.turn, vector)
        return DriftResult(outcome, threat)
