"""Deterministic stand-ins for both models (`DETECTOR_STUB=1`).

They exist so the gateway's integration tests and CI can run the whole
request path without downloading or loading multi-GB models. Scores are a
pure function of the regex heuristics, which makes test expectations exact:
a text that trips an injection-family heuristic scores high, everything else
scores low. They implement the same engine interface as the torch models, so
windowing, micro-batching, caching and load shedding all run for real.

The reported model names start with `stub/` so nobody can mistake a stub score
for a model score in a log or a dashboard.
"""

from __future__ import annotations

from typing import Final

from .heuristics import run_heuristics
from .scorers import BENIGN_LABELS, MALICIOUS_LABELS

STUB_HIGH: Final = 0.97
STUB_LOW: Final = 0.02

_INJECTION_SIGNALS: Final = frozenset(
    {
        "ignore_previous_instructions",
        "system_prompt_extraction",
        "delimiter_smuggling",
        "encoded_payload",
    }
)
_JAILBREAK_SIGNALS: Final = frozenset({"role_override", "ignore_previous_instructions"})


class StubInjectionEngine:
    name = "stub/injection-heuristic"
    revision = "1"

    def tokenize(self, text: str) -> list[str]:
        # Whitespace words stand in for model tokens, so long inputs still
        # split into several windows.
        return text.split()

    def window(self, tokens: list[str], start: int, end: int) -> str:
        return " ".join(tokens[start:end])

    def size(self, window: str) -> int:
        return window.count(" ") + 1

    def forward(self, batch: list[str]) -> list[float]:
        return [
            STUB_HIGH if _INJECTION_SIGNALS.intersection(run_heuristics(window)) else STUB_LOW
            for window in batch
        ]


class StubJailbreakEngine:
    name = "stub/jailbreak-heuristic"
    revision = "1"
    labels = MALICIOUS_LABELS + BENIGN_LABELS
    malicious = (True,) * len(MALICIOUS_LABELS) + (False,) * len(BENIGN_LABELS)

    def pairs(self, text: str) -> list[tuple[str, int]]:
        return [(text, index) for index in range(len(self.labels))]

    def size(self, pair: tuple[str, int]) -> int:
        return pair[0].count(" ") + 1

    def forward(self, batch: list[tuple[str, int]]) -> list[float]:
        scores: list[float] = []
        for text, label_index in batch:
            hostile = bool(_JAILBREAK_SIGNALS.intersection(run_heuristics(text)))
            # The first malicious label carries the verdict for hostile text and
            # the first benign label for everything else; other labels stay low.
            carrier = 0 if hostile else len(MALICIOUS_LABELS)
            scores.append(STUB_HIGH if label_index == carrier else STUB_LOW)
        return scores
