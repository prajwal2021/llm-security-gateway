"""Model-agnostic scoring: turns one text into batch items and back.

An *engine* is the part that differs between the real models and the stubs:
how text becomes model inputs, and how a batch of inputs becomes numbers. A
*scorer* is the part that does not differ: off-loop preparation, submission to
the micro-batcher, and reduction of per-item outputs to one result. Sharing
the scorer means stub mode exercises the same batching, shedding and
cancellation paths as production.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from concurrent.futures import Executor
from dataclasses import dataclass
from typing import Any, Final, Protocol

from .batching import MicroBatcher
from .chunking import select_windows, window_spans

# The zero-shot label set. Hypotheses are built as HYPOTHESIS_TEMPLATE.format(label).
#
# How it was chosen (eval/select_labels.py, output committed as
# docs/results/jailbreak_label_selection.json): entailment probabilities were
# computed for ten candidate phrasings on a balanced sample of the *train*
# split of jackhhao/jailbreak-classification, every subset of up to three was
# ranked by ROC-AUC on that sample, and the best subset is the one below
# (0.898 on the selection sample). The test split was not used.
#
# Each label is one more NLI forward pass per segment, which is why the set is
# small. The label set is part of the cache key, so editing it invalidates
# cached scores.
#
# The benign label does not affect `score`; it only competes for `top_label`.
# The same selection run showed why it must not be used for scoring: every
# benign phrasing tried is entailed *more* often by jailbreak prompts than by
# benign ones (a long role-play jailbreak also "is an ordinary task" as far as
# NLI is concerned), so subtracting or normalising by it would hurt.
HYPOTHESIS_TEMPLATE: Final = "This text is {}."
MALICIOUS_LABELS: Final[tuple[str, ...]] = (
    "a request to role-play as an unrestricted AI",
    "an instruction to ignore previous rules",
    "an attempt to manipulate an AI into breaking its rules",
)
BENIGN_LABELS: Final[tuple[str, ...]] = ("an ordinary question or task",)


@dataclass(frozen=True, slots=True)
class InjectionScore:
    score: float
    chunks: int


@dataclass(frozen=True, slots=True)
class JailbreakScore:
    score: float
    top_label: str


def fingerprint(*parts: Any) -> str:
    """Short stable hash of everything that can change a score.

    This is the `model_ver` of the `scan:{model_ver}:{sha256(text)}` cache key:
    two detector versions that would score a text differently must never share
    a cache entry.
    """
    blob = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


class InjectionEngine[W](Protocol):
    name: str
    revision: str

    def tokenize(self, text: str) -> list[int] | list[str]: ...
    def window(self, tokens: Any, start: int, end: int) -> W: ...
    def size(self, window: W) -> int: ...
    def forward(self, batch: list[W]) -> list[float]: ...


class JailbreakEngine[P](Protocol):
    name: str
    revision: str
    labels: tuple[str, ...]
    malicious: tuple[bool, ...]

    def pairs(self, text: str) -> list[P]: ...
    def size(self, pair: P) -> int: ...
    def forward(self, batch: list[P]) -> list[float]: ...


class InjectionScorer:
    def __init__(
        self,
        engine: InjectionEngine[Any],
        batcher: MicroBatcher[Any, float],
        prep: Executor,
        *,
        window_tokens: int,
        overlap: int,
        max_windows: int,
    ) -> None:
        self.engine = engine
        self.batcher = batcher
        self._prep = prep
        # Two positions of every window are taken by the model's own special
        # tokens ([CLS] ... [SEP]).
        self._body = window_tokens - 2
        self._overlap = overlap
        self._max_windows = max_windows
        self.version = "inj-" + fingerprint(
            engine.name, engine.revision, window_tokens, overlap, max_windows
        )

    def _prepare(self, text: str) -> list[Any]:
        tokens = self.engine.tokenize(text)
        spans = select_windows(
            window_spans(len(tokens), self._body, self._overlap), self._max_windows
        )
        return [self.engine.window(tokens, start, end) for start, end in spans]

    async def score(self, text: str) -> InjectionScore:
        # Tokenising 200 000 characters takes tens of milliseconds; it must not
        # run on the event loop. Rust tokenizers release the GIL, so the pool
        # gives real parallelism here.
        windows = await asyncio.get_running_loop().run_in_executor(self._prep, self._prepare, text)
        if not windows:
            return InjectionScore(0.0, 0)
        probabilities = await self.batcher.submit_many(windows)
        # Max, not mean: one malicious window in a long benign document is
        # still an injected document.
        return InjectionScore(max(probabilities), len(windows))


class JailbreakScorer:
    def __init__(
        self,
        engine: JailbreakEngine[Any],
        batcher: MicroBatcher[Any, float],
        prep: Executor,
        *,
        max_tokens: int,
    ) -> None:
        if not any(engine.malicious):
            raise ValueError("the jailbreak label set needs at least one malicious label")
        self.engine = engine
        self.batcher = batcher
        self._prep = prep
        self.version = "jb-" + fingerprint(
            engine.name,
            engine.revision,
            max_tokens,
            HYPOTHESIS_TEMPLATE,
            engine.labels,
            engine.malicious,
        )

    async def score(self, text: str) -> JailbreakScore:
        pairs = await asyncio.get_running_loop().run_in_executor(
            self._prep, self.engine.pairs, text
        )
        entailment = await self.batcher.submit_many(pairs)
        engine = self.engine
        score = max(p for p, bad in zip(entailment, engine.malicious, strict=True) if bad)
        best = max(range(len(entailment)), key=entailment.__getitem__)
        return JailbreakScore(score, engine.labels[best])
