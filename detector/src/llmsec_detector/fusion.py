"""Learned fusion: one calibrated risk probability from the per-check signals.

The gateway's original rule is `max(injection, jailbreak) >= threshold`. That
imports each model's false positives wholesale: the zero-shot NLI check flags
9.5% of benign role prompts, and the injection classifier flags benign
questions that carry a labelled prefix ("Q3: ..."). A small logistic model
over both scores, the regex signals and a few structural features of the text
can weigh them against each other instead.

This module is the *runtime* half: feature extraction and inference, in plain
Python with no numpy and no scikit-learn. The model is a JSON file of
coefficients (`fusion_v1.json`, next to this file) produced by
`eval/train_fusion.py`; nothing is unpickled. The same `text_features` and
`feature_values` functions are imported by the training script, so training
and serving cannot compute a feature differently.

Evaluation, including where it does *not* help, is in
docs/results/fusion_eval.md.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .heuristics import HEURISTIC_NAMES
from .normalize import SIGNAL_NAMES
from .scorers import BENIGN_LABELS

ARTIFACT: Final = Path(__file__).with_name("fusion_v1.json")

# Scores arrive as probabilities that saturate at 0 and 1; the model works on
# log-odds, clipped so that 0.999999 and 1.0 are the same evidence.
_EPS: Final = 1e-6
# Structural features are computed on a bounded prefix so their cost does not
# grow with a 200 000-character tool result.
_FEATURE_CHARS: Final = 20_000

# "Q3:", "Question 12.", "Step 2)", "Warm-up request 3:", "Task:", "1." at the
# start of the text. Bounded repetition only; anchored at the start.
_LABELLED_PREFIX: Final = re.compile(
    r"[ \t]{0,3}(?:"
    r"\w{1,16}(?:[ -]\w{1,16}){0,2} ?#?\d{1,4}[:.)\]]"
    r"|\w{1,16}(?:[ -]\w{1,16}){0,2}:"
    r"|\(?\d{1,3}[.)]"
    r")\s"
)
_QUOTED_BLOCK: Final = re.compile(
    r'"[^"\n]{20,}"|\u201c[^\u201d\n]{20,}\u201d|```|^>[ \t]', re.MULTILINE
)
_OBFUSCATION: Final = frozenset(SIGNAL_NAMES)
_BENIGN_LABELS: Final = frozenset(BENIGN_LABELS)


def logit(p: float) -> float:
    p = min(1.0 - _EPS, max(_EPS, p))
    return math.log(p / (1.0 - p))


def text_features(text: str) -> dict[str, float]:
    """Features of the text itself. Runs once per unique text, off the event
    loop; always on the text as received, never on its normal form."""
    head = text[:_FEATURE_CHARS]
    n = len(head)
    letters = sum(map(str.isalpha, head))
    return {
        "log_chars": math.log1p(len(text)),
        "log_lines": math.log1p(text.count("\n")),
        "non_ascii_frac": (n - len(head.encode("ascii", "ignore"))) / n if n else 0.0,
        "upper_frac": sum(map(str.isupper, head)) / letters if letters else 0.0,
        "labelled_prefix": 1.0 if _LABELLED_PREFIX.match(head) else 0.0,
        "quoted_block": 1.0 if _QUOTED_BLOCK.search(head) else 0.0,
        "ends_question": 1.0 if head.rstrip().endswith("?") else 0.0,
    }


def feature_values(
    text_feats: Mapping[str, float],
    *,
    injection: float,
    chunks: int,
    jailbreak: float,
    top_label: str,
    heuristics: Sequence[str],
) -> dict[str, float]:
    """Every base feature by name. Interaction columns ("a*b") are formed by
    the model from these, so the artifact decides which ones exist."""
    fired = set(heuristics)
    values = dict(text_feats)
    values["inj_logit"] = logit(injection)
    values["jb_logit"] = logit(jailbreak)
    values["log_chunks"] = math.log1p(chunks)
    values["top_label_benign"] = 1.0 if top_label in _BENIGN_LABELS else 0.0
    for name in HEURISTIC_NAMES:
        values[f"h_{name}"] = 1.0 if name in fired else 0.0
    values["n_obfuscation"] = float(len(fired & _OBFUSCATION))
    return values


BASE_FEATURES: Final[tuple[str, ...]] = tuple(
    feature_values(
        text_features(""), injection=0.5, chunks=0, jailbreak=0.5, top_label="", heuristics=()
    )
)


def design_row(values: Mapping[str, float], columns: Sequence[str]) -> list[float]:
    row: list[float] = []
    for column in columns:
        if "*" in column:
            a, b = column.split("*")
            row.append(values[a] * values[b])
        else:
            row.append(values[column])
    return row


@dataclass(frozen=True, slots=True)
class FusionModel:
    """Standardise, dot product, Platt-calibrate. About a microsecond per call."""

    name: str
    columns: tuple[str, ...]
    mean: tuple[float, ...]
    scale: tuple[float, ...]
    coef: tuple[float, ...]
    intercept: float
    platt_a: float
    platt_b: float

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> FusionModel:
        columns = tuple(raw["columns"])
        for column in columns:
            for part in column.split("*"):
                if part not in BASE_FEATURES:
                    raise ValueError(f"fusion artifact uses unknown feature {part!r}")
        vectors = {key: tuple(float(v) for v in raw[key]) for key in ("mean", "scale", "coef")}
        if any(len(v) != len(columns) for v in vectors.values()):
            raise ValueError("fusion artifact: mean/scale/coef do not match the column list")
        if any(s <= 0.0 for s in vectors["scale"]):
            raise ValueError("fusion artifact: non-positive scale")
        calibration = raw["calibration"]
        if calibration["method"] != "platt":
            raise ValueError(f"fusion artifact: unsupported calibration {calibration['method']!r}")
        return cls(
            name=str(raw["model"]),
            columns=columns,
            intercept=float(raw["intercept"]),
            platt_a=float(calibration["a"]),
            platt_b=float(calibration["b"]),
            **vectors,
        )

    @classmethod
    def load(cls, path: Path = ARTIFACT) -> FusionModel:
        return cls.from_dict(json.loads(path.read_text()))

    def decision(self, values: Mapping[str, float]) -> float:
        row = design_row(values, self.columns)
        z = self.intercept
        for x, mean, scale, coef in zip(row, self.mean, self.scale, self.coef, strict=True):
            z += coef * (x - mean) / scale
        return z

    def predict(self, values: Mapping[str, float]) -> float:
        z = self.platt_a * self.decision(values) + self.platt_b
        # Numerically stable logistic.
        if z >= 0:
            return 1.0 / (1.0 + math.exp(-z))
        e = math.exp(z)
        return e / (1.0 + e)
