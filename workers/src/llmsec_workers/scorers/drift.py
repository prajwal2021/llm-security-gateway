"""Session drift scorer: the Celery-facing wrapper around `drift.engine`."""

from __future__ import annotations

from functools import cached_property

from ..config import get_settings
from ..drift.engine import DriftEngine
from ..events import InteractionEvent
from ..metrics import SESSION_STATE
from ..models import get_embedder
from .base import ScoreResult, register


@register
class DriftScorer:
    """score = this turn's risk; label = the session state after this turn.

    Unlike the other scorers this one looks at the *prompt*, so it also
    applies to blocked requests: an attacker's blocked attempts are exactly
    the turns that should weigh on the session.
    """

    name = "drift"

    @cached_property
    def _engine(self) -> DriftEngine:
        import redis

        from ..drift.vectors import make_client

        s = get_settings()
        return DriftEngine(
            get_embedder(),
            redis.Redis.from_url(s.redis_url, decode_responses=True),
            make_client(s.qdrant_url),
            s.drift,
        )

    def applies(self, event: InteractionEvent) -> bool:
        # Without a session id there is no trajectory to track.
        return bool(event.session_id) and bool(event.prompt.strip())

    def score(self, event: InteractionEvent) -> ScoreResult:
        res = self._engine.process(event)
        o, t = res.outcome, res.threat
        if o.applied:
            SESSION_STATE.labels(tenant=event.tenant_id, state=o.state).inc()
        return ScoreResult(
            score=o.risk,
            label=o.state,
            model=get_embedder().name,
            details={
                "applied": o.applied,
                "turn": o.turn,
                "health": round(o.health, 4),
                "prev_state": o.prev_state,
                "drift": round(o.drift, 4),
                "anchor_sim": round(o.sim, 4),
                "late_by": o.late_by,
                "threat": round(t.score, 4),
                # Identifier and category only: the exemplar text is attack
                # content and does not belong in an analytics column.
                "exemplar_id": t.exemplar_id,
                "exemplar_category": t.category,
                "exemplar_cosine": round(t.cosine, 4),
                "exemplar_freshness": round(t.freshness, 4),
            },
        )
