"""Groundedness of the response against the context the model was given."""

from __future__ import annotations

from functools import cached_property

import numpy as np

from ..config import get_settings
from ..events import InteractionEvent
from ..models import SequenceClassifier
from .base import ScoreResult, register
from .text import chunk_text, split_sentences

_PREMISE_CHARS = 900
_PREMISE_OVERLAP = 150  # so a fact straddling a cut is whole in one window
_MAX_SENTENCES = 24
_MAX_PREMISES = 16
_SUPPORT_THRESHOLD = 0.5


@register
class HallucinationScorer:
    """score = fraction of response sentences that no context passage entails.

    For each response sentence (hypothesis) we take the maximum entailment
    probability over all context chunks (premises) from an NLI cross-encoder;
    the sentence is "supported" if that maximum is at least 0.5.

    This measures *groundedness in the supplied context*, nothing more. It
    cannot say whether an ungrounded sentence is false, and without context
    there is nothing to ground against, so `applies` is False then: the scorer
    stays silent rather than emit a number that would look like a
    hallucination rate. Cost is |sentences| x |premises| pair inferences, so
    both are capped and the caps are reported in `details`.
    """

    name = "hallucination"

    @cached_property
    def _nli(self) -> SequenceClassifier:
        s = get_settings()
        return SequenceClassifier(s.nli_model, s.torch_threads)

    def applies(self, event: InteractionEvent) -> bool:
        return event.has_response and any(c.strip() for c in event.context)

    def score(self, event: InteractionEvent) -> ScoreResult:
        all_sentences = split_sentences(event.response)
        all_premises = [
            chunk
            for passage in event.context
            for chunk in chunk_text(passage, _PREMISE_CHARS, _PREMISE_OVERLAP)
        ]
        sentences = all_sentences[:_MAX_SENTENCES]
        premises = all_premises[:_MAX_PREMISES]
        details = {
            "sentences": len(sentences),
            "premises": len(premises),
            "sentences_truncated": len(all_sentences) > len(sentences),
            "premises_truncated": len(all_premises) > len(premises),
        }
        if not sentences or not premises:
            # A response of only fragments makes no checkable claims.
            return ScoreResult(0.0, "grounded", self._nli.name, {**details, "unsupported": 0})

        left = [p for _ in sentences for p in premises]
        right = [s for s in sentences for _ in premises]
        logits = self._nli.logits(left, right)
        e = np.exp(logits - logits.max(axis=1, keepdims=True))
        entail = (e / e.sum(axis=1, keepdims=True))[:, self._nli.labels["entailment"]]
        support = entail.reshape(len(sentences), len(premises)).max(axis=1)
        unsupported = int((support < _SUPPORT_THRESHOLD).sum())
        score = unsupported / len(sentences)
        label = "grounded" if score <= 0.2 else "partially_grounded" if score < 0.6 else "ungrounded"
        return ScoreResult(
            score=score,
            label=label,
            model=self._nli.name,
            details={
                **details,
                "unsupported": unsupported,
                "min_support": round(float(support.min()), 4),
                "mean_support": round(float(support.mean()), 4),
            },
        )
