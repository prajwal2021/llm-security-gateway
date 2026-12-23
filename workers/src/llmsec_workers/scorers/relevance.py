"""Prompt/response relevance as embedding similarity."""

from __future__ import annotations

from ..events import InteractionEvent
from ..models import get_embedder
from .base import ScoreResult, register

_OFF_TOPIC_BELOW = 0.25


@register
class RelevanceScorer:
    """score = max(0, cos(embed(prompt), embed(response))).

    A deliberately cheap proxy: it reuses the embedder the drift scorer has
    already loaded and costs two short forward passes. It detects answers
    that are about something else entirely (wrong tool output, derailed
    generation). It does not measure whether the answer is *correct* or
    *complete*, and legitimately terse answers ("Yes.") score low.
    """

    name = "relevance"

    def applies(self, event: InteractionEvent) -> bool:
        return event.has_response and bool(event.prompt.strip())

    def score(self, event: InteractionEvent) -> ScoreResult:
        embedder = get_embedder()
        p, r = embedder.embed([event.prompt, event.response])
        cos = float(p @ r)
        score = min(1.0, max(0.0, cos))
        return ScoreResult(
            score=score,
            label="off_topic" if score < _OFF_TOPIC_BELOW else "relevant",
            model=embedder.name,
            details={"cosine": round(cos, 4)},
        )
