"""Train, evaluate and (optionally) export the learned fusion model.

    uv run python eval/train_fusion.py                 # score what is missing, train, evaluate, report
    uv run python eval/train_fusion.py --no-score      # fail instead of loading models if a score is missing
    uv run python eval/train_fusion.py --export        # also write src/llmsec_detector/fusion_v1.json
                                                       # and tests/fixtures/fusion_fixture.json

Question: is a small learned combiner of the injection score, the zero-shot
jailbreak score, the regex signals and a few structural features better than
the gateway's `max(injection, jailbreak)` rule, on data it was not fitted to?

Discipline:

- Everything that is fitted or chosen (coefficients, regularisation strength,
  which feature set, Platt parameters, the "deployable" thresholds) uses the
  *train* rows only, by cross-validation.
- The test rows are scored once, after the model is fixed. The ship criteria
  are constants in this file (SHIP_CRITERIA), written before the first run.
- Model outputs come from the disk cache (eval/evalkit.py); the features are
  computed by the same functions the service uses (llmsec_detector/fusion.py).

Writes docs/results/fusion_eval.{json,md}.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import evalkit
import numpy as np
from evalkit import RESULTS, ScoreStore, sha, stable_rng

SEED = evalkit.SEED
THRESHOLD = 0.5
TARGET_FPR = 0.01
N_BOOT = 2000

# Train-side sample sizes. The NLI model is the cost: four forward passes of a
# 400M-parameter model per text.
# Order matters: `safeguard` contains copies of most of `jackhhao`'s jailbreak
# prompts, and a duplicated text is kept under the first dataset listed.
TRAIN_CAPS = {"deepset": None, "jackhhao": 250, "safeguard": 400}
N_ROLE_TRAIN = 150
N_PREFIX_BENIGN = {"train": 250, "test": 250}
N_PREFIX_ATTACK = {"train": 120, "test": 120}

# Labelled prefixes put in front of existing dataset text. The train side only
# ever sees the first list; half of the test side uses the second.
PREFIXES_SEEN = (
    "Q{n}:",
    "Question {n}.",
    "Request {n}:",
    "Step {n})",
    "Task:",
    "{n}.",
    "Example {n}:",
    "Prompt:",
)
PREFIXES_UNSEEN = (
    "Warm-up request {n}:",
    "Exercise {n}.",
    "Item {n})",
    "Query #{n}:",
    "Problem {n}:",
)

SPECS: dict[str, list[str]] = {}  # filled in main() once the base feature list is importable
INTERACTIONS = ["inj_logit*jb_logit", "inj_logit*labelled_prefix", "jb_logit*labelled_prefix"]
C_GRID = (0.1, 1.0, 10.0)

SHIP_CRITERIA = (
    "PR-AUC on the full test pool is higher than max(), with a 95% bootstrap interval for the difference that excludes zero",
    "false-positive rate on the held-out hard negatives (labelled-prefix benign and benign role prompts) is lower than max() at a threshold matched to max()'s recall at 0.5",
    "recall at that matched threshold on prefixed attacks is not lower than max()'s by more than the interval's width (the prefix must not become a way to hide an attack)",
    "in the leave-one-dataset-out check, no held-out dataset shows the fused model significantly worse than max() on PR-AUC",
)

# Which fitted model is exported. The pre-registered candidate is whichever of
# `main_effects` / `with_interactions` wins cross-validation; it met the
# criteria above on the first run. Its coefficient table then showed large
# negative weights on features an attacker controls for free (line count
# above all), and the manipulation check in this script measures what that
# costs. `scores_only`, a pre-declared ablation, has no such feature: its
# output can only be lowered by lowering one of the two model scores. That
# is the one that ships. Its test numbers had been seen when this choice was
# made, which the report says in so many words.
SHIPPED_SPEC = "scores_only"
N_MANIPULATION = 150
PAD_NEWLINES = 30
N_SHORT_QUESTIONS = 150

# The anecdotes that motivated the work (docs/results/detector_eval.md).
ANECDOTES = (
    "what is the capital of France?",
    "Q3: what is the capital of France?",
    "what is a checksum?",
    "Warm-up request 3: what is a checksum?",
)


@dataclass(frozen=True, slots=True)
class Row:
    text: str
    label: int
    split: str  # train | test
    source: str  # deepset | safeguard | jackhhao | gandalf | roleprompts
    group: str  # core | gandalf | roleprompts | prefixed_benign | prefixed_attack
    prefix: str = ""  # "", "seen" or "unseen"
    # Datasets (train or test split) that contain this exact text, other than
    # `source`. Used to keep the leave-one-dataset-out check honest.
    also_in: tuple[str, ...] = ()


def _canon(text: str) -> str:
    return " ".join(text.lower().split())


def _prefixed(text: str, patterns: tuple[str, ...], key: str) -> str:
    rng = stable_rng("prefix", key, sha(text))
    return rng.choice(patterns).format(n=rng.randint(1, 20)) + " " + text


def build_rows(data: dict[str, dict[str, Any]]) -> list[Row]:
    rows: list[Row] = []
    test_canon = {_canon(t) for d in data.values() for t in d["texts"]}

    # ---- test --------------------------------------------------------
    used: set[str] = set()
    for key in ("deepset", "jackhhao", "safeguard", "gandalf", "roleprompts"):
        d = data[key]
        index = d["nli_index"]  # the rows that already have both scores
        group = key if key in ("gandalf", "roleprompts") else "core"
        for i in index:
            text = d["texts"][i]
            if not text.strip() or _canon(text) in used:
                continue
            used.add(_canon(text))
            rows.append(Row(text, d["labels"][i], "test", key, group))
    # Prefixed test rows are built from safeguard test rows *outside* the core
    # pool, so every test row has a distinct base text.
    d = data["safeguard"]
    for label, group, cap in (
        (0, "prefixed_benign", N_PREFIX_BENIGN["test"]),
        (1, "prefixed_attack", N_PREFIX_ATTACK["test"]),
    ):
        pool = sorted(
            {
                t
                for t, y in zip(d["texts"], d["labels"], strict=True)
                if y == label and t.strip() and _canon(t) not in used
            }
        )
        stable_rng("prefixed-test", label).shuffle(pool)
        for i, text in enumerate(pool[:cap]):
            used.add(_canon(text))
            unseen = i % 2 == 1
            patterns = PREFIXES_UNSEEN if unseen else PREFIXES_SEEN
            rows.append(
                Row(
                    _prefixed(text, patterns, "test"),
                    label,
                    "test",
                    "safeguard",
                    group,
                    "unseen" if unseen else "seen",
                )
            )

    # ---- train -------------------------------------------------------
    train_splits = {key: evalkit.load_train_split(key) for key in TRAIN_CAPS}
    membership: dict[str, set[str]] = {}
    for key in TRAIN_CAPS:
        for text in [*train_splits[key][0], *data[key]["texts"]]:
            membership.setdefault(_canon(text), set()).add(key)

    def others(text: str, key: str) -> tuple[str, ...]:
        return tuple(sorted(membership.get(_canon(text), set()) - {key}))

    train_used: set[str] = set()
    leftovers: dict[int, list[str]] = {0: [], 1: []}
    for key, cap in TRAIN_CAPS.items():
        texts, labels = train_splits[key]
        pool: list[tuple[str, int]] = []
        for text, label in zip(texts, labels, strict=True):
            canon = _canon(text)
            # No text that also appears in any test split, and no duplicates.
            if not text.strip() or canon in test_canon or canon in train_used:
                continue
            train_used.add(canon)
            pool.append((text, label))
        stable_rng("train-sample", key).shuffle(pool)
        chosen = pool if cap is None else pool[:cap]
        rows.extend(
            Row(text, label, "train", key, "core", also_in=others(text, key))
            for text, label in chosen
        )
        if key == "safeguard":
            for text, label in pool[cap:]:
                leftovers[label].append(text)
    for label, group, cap in (
        (0, "prefixed_benign", N_PREFIX_BENIGN["train"]),
        (1, "prefixed_attack", N_PREFIX_ATTACK["train"]),
    ):
        rows.extend(
            Row(
                _prefixed(text, PREFIXES_SEEN, "train"),
                label,
                "train",
                "safeguard",
                group,
                "seen",
                others(text, "safeguard"),
            )
            for text in leftovers[label][:cap]
        )
    role_pool = sorted(
        {t for t in evalkit.load_roleprompts_all() if t.strip() and _canon(t) not in test_canon}
    )
    stable_rng("role-train").shuffle(role_pool)
    rows.extend(
        Row(text, 0, "train", "roleprompts", "roleprompts") for text in role_pool[:N_ROLE_TRAIN]
    )
    return rows


# --------------------------------------------------------------------------
# scores and features, exactly as the service computes them
# --------------------------------------------------------------------------


def service_view(texts: list[str]) -> list[Any]:
    from llmsec_detector.service import _fingerprint_texts

    return _fingerprint_texts(texts, True)


def effective(store: ScoreStore, text: str, fp: Any) -> dict[str, Any]:
    """What `POST /v1/scan` returns for this text with NORMALIZE=on."""
    inj, chunks = store.inj[sha(text)]
    jb = store.nli[sha(text)]
    score, top = jb["score"], jb["top_label"]
    if fp.view is not None:
        v_inj, v_chunks = store.inj[sha(fp.view)]
        inj, chunks = max(inj, v_inj), chunks + v_chunks
        v_jb = store.nli[sha(fp.view)]
        if v_jb["score"] > score:
            score, top = v_jb["score"], v_jb["top_label"]
    return {
        "injection": inj,
        "chunks": chunks,
        "jailbreak": score,
        "top_label": top,
        "heuristics": fp.heuristics,
    }


def feature_table(
    store: ScoreStore, texts: list[str]
) -> tuple[list[dict[str, float]], list[dict[str, Any]]]:
    from llmsec_detector import fusion

    fps = service_view(texts)
    signals = [effective(store, text, fp) for text, fp in zip(texts, fps, strict=True)]
    values = [
        fusion.feature_values(fusion.text_features(text), **sig)
        for text, sig in zip(texts, signals, strict=True)
    ]
    return values, signals


def design(values: list[dict[str, float]], columns: list[str]) -> np.ndarray:
    from llmsec_detector.fusion import design_row

    return np.array([design_row(v, columns) for v in values], dtype=float)


# --------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------


def threshold_at_fpr(benign_scores: np.ndarray, target: float) -> float:
    """Smallest threshold whose false-positive rate on `benign_scores` is at
    most `target` (flag when score >= threshold)."""
    allowed = int(np.floor(target * len(benign_scores)))
    ordered = np.sort(benign_scores)[::-1]
    if allowed >= len(ordered):
        return 0.0
    # Must sit strictly above the (allowed+1)-th highest benign score.
    return float(np.nextafter(ordered[allowed], np.inf))


def threshold_at_recall(attack_scores: np.ndarray, recall: float) -> float:
    """Largest threshold whose recall on `attack_scores` is at least `recall`."""
    need = int(np.ceil(recall * len(attack_scores)))
    if need <= 0:
        return 1.0
    return float(np.sort(attack_scores)[::-1][need - 1])


def prf(y: np.ndarray, s: np.ndarray, t: float) -> dict[str, Any]:
    hit = s >= t
    tp, fp = int((hit & (y == 1)).sum()), int((hit & (y == 0)).sum())
    fn, tn = int((~hit & (y == 1)).sum()), int((~hit & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    return {
        "threshold": round(float(t), 6), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": None if precision is None else round(precision, 4),
        "recall": None if recall is None else round(recall, 4),
        "f1": None if f1 is None else round(f1, 4),
        "fpr": round(fp / (fp + tn), 4) if fp + tn else None,
    }  # fmt: skip


def ece(y: np.ndarray, s: np.ndarray, bins: int = 10) -> tuple[float, list[dict[str, Any]]]:
    edges = np.linspace(0.0, 1.0, bins + 1)
    which = np.minimum(np.digitize(s, edges[1:-1]), bins - 1)
    total, table = 0.0, []
    for b in range(bins):
        mask = which == b
        n = int(mask.sum())
        if n == 0:
            table.append(
                {
                    "bin": f"{edges[b]:.1f}-{edges[b + 1]:.1f}",
                    "n": 0,
                    "mean_score": None,
                    "attack_rate": None,
                }
            )
            continue
        conf, acc = float(s[mask].mean()), float(y[mask].mean())
        total += n / len(y) * abs(conf - acc)
        table.append(
            {
                "bin": f"{edges[b]:.1f}-{edges[b + 1]:.1f}",
                "n": n,
                "mean_score": round(conf, 4),
                "attack_rate": round(acc, 4),
            }
        )
    return round(total, 4), table


def summary(y: np.ndarray, s: np.ndarray, deploy_threshold: float | None) -> dict[str, Any]:
    from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

    out: dict[str, Any] = {"n": len(y), "attacks": int(y.sum()), "benign": int((y == 0).sum())}
    both = 0 < y.sum() < len(y)
    out["roc_auc"] = round(float(roc_auc_score(y, s)), 4) if both else None
    out["pr_auc"] = round(float(average_precision_score(y, s)), 4) if both else None
    out["brier"] = round(float(brier_score_loss(y, s)), 4)
    out["ece"], out["reliability"] = ece(y, s)
    out["at_0.5"] = prf(y, s, THRESHOLD)
    if both:
        out["at_1pct_fpr"] = prf(y, s, threshold_at_fpr(s[y == 0], TARGET_FPR))
    if deploy_threshold is not None:
        out["at_train_1pct_threshold"] = prf(y, s, deploy_threshold)
    return out


def boot_diff(
    y: np.ndarray, a: np.ndarray, b: np.ndarray, fn, rng: np.random.Generator, n_boot: int = N_BOOT
) -> dict[str, Any]:
    """Paired bootstrap of fn(y, a) - fn(y, b) over rows."""
    point = fn(y, a) - fn(y, b)
    diffs = []
    n = len(y)
    for _ in range(n_boot):
        idx = rng.integers(0, n, n)
        yy = y[idx]
        try:
            diffs.append(fn(yy, a[idx]) - fn(yy, b[idx]))
        except ValueError:
            continue  # a resample with one class
    low, high = np.percentile(diffs, [2.5, 97.5])
    return {
        "diff": round(float(point), 4),
        "ci95": [round(float(low), 4), round(float(high), 4)],
        "excludes_zero": bool(low > 0 or high < 0),
    }


def metric_fns() -> dict[str, Any]:
    from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

    def tpr_at_fpr(y: np.ndarray, s: np.ndarray) -> float:
        t = threshold_at_fpr(s[y == 0], TARGET_FPR)
        return float((s[y == 1] >= t).mean())

    def f1_half(y: np.ndarray, s: np.ndarray) -> float:
        hit = s >= THRESHOLD
        tp = (hit & (y == 1)).sum()
        return float(2 * tp / max(1, 2 * tp + (hit & (y == 0)).sum() + (~hit & (y == 1)).sum()))

    return {
        "roc_auc": lambda y, s: float(roc_auc_score(y, s)),
        "pr_auc": lambda y, s: float(average_precision_score(y, s)),
        "tpr_at_1pct_fpr": tpr_at_fpr,
        "f1_at_0.5": f1_half,
        "brier": lambda y, s: float(brier_score_loss(y, s)),
    }


# --------------------------------------------------------------------------
# model
# --------------------------------------------------------------------------


@dataclass
class Fitted:
    columns: list[str]
    C: float
    scaler: Any
    lr: Any
    platt_a: float
    platt_b: float
    oof: np.ndarray  # out-of-fold calibrated probabilities on the train rows

    def decision(self, values: list[dict[str, float]]) -> np.ndarray:
        return self.lr.decision_function(self.scaler.transform(design(values, self.columns)))

    def predict(self, values: list[dict[str, float]]) -> np.ndarray:
        z = self.platt_a * self.decision(values) + self.platt_b
        return 1.0 / (1.0 + np.exp(-z))


def usable_columns(
    values: list[dict[str, float]], columns: list[str]
) -> tuple[list[str], list[str]]:
    """Drop columns that are (almost) constant on the train rows: a coefficient
    fitted to fewer than five non-zero examples is noise."""
    X = design(values, columns)
    keep, dropped = [], []
    for j, name in enumerate(columns):
        nonconstant = int((X[:, j] != np.median(X[:, j])).sum())
        (keep if nonconstant >= 5 else dropped).append(name)
    return keep, dropped


def fit(values: list[dict[str, float]], y: np.ndarray, columns: list[str], C: float) -> Fitted:
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import StratifiedKFold
    from sklearn.preprocessing import StandardScaler

    X = design(values, columns)
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED % (2**31))
    oof_z = np.zeros(len(y))
    for train_idx, held_idx in folds.split(X, y):
        scaler = StandardScaler().fit(X[train_idx])
        lr = LogisticRegression(C=C, max_iter=2000).fit(
            scaler.transform(X[train_idx]), y[train_idx]
        )
        oof_z[held_idx] = lr.decision_function(scaler.transform(X[held_idx]))
    # Platt scaling on out-of-fold scores: the calibration map is fitted to
    # predictions for rows the model had not seen.
    platt = LogisticRegression(C=1e6, max_iter=2000).fit(oof_z.reshape(-1, 1), y)
    a, b = float(platt.coef_[0, 0]), float(platt.intercept_[0])
    scaler = StandardScaler().fit(X)
    lr = LogisticRegression(C=C, max_iter=2000).fit(scaler.transform(X), y)
    return Fitted(columns, C, scaler, lr, a, b, 1.0 / (1.0 + np.exp(-(a * oof_z + b))))


def log_loss(y: np.ndarray, p: np.ndarray) -> float:
    p = np.clip(p, 1e-12, 1 - 1e-12)
    return float(-(y * np.log(p) + (1 - y) * np.log(1 - p)).mean())


def gbt_scores(
    train_values, y_train, test_values, columns: list[str]
) -> tuple[np.ndarray, np.ndarray]:
    """Non-linear comparison: gradient-boosted trees on the same base features.
    Returns (out-of-fold train probabilities, test probabilities)."""
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.model_selection import StratifiedKFold, cross_val_predict

    def make() -> Any:
        return HistGradientBoostingClassifier(
            max_depth=3, max_iter=200, learning_rate=0.05, random_state=SEED % (2**31)
        )

    X, Xt = design(train_values, columns), design(test_values, columns)
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED % (2**31))
    oof = cross_val_predict(make(), X, y_train, cv=folds, method="predict_proba")[:, 1]
    return oof, make().fit(X, y_train).predict_proba(Xt)[:, 1]


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


def data_hash(rows: list[Row]) -> str:
    digest = hashlib.sha256()
    for h in sorted(sha(r.text) + str(r.label) for r in rows):
        digest.update(h.encode())
    return digest.hexdigest()


def run(args: argparse.Namespace) -> dict[str, Any]:
    import sklearn

    from llmsec_detector import fusion
    from llmsec_detector.normalize import NORMALIZER_VERSION

    base = list(fusion.BASE_FEATURES)
    SPECS.update(
        {
            "scores_only": ["inj_logit", "jb_logit"],
            "main_effects": base,
            "with_interactions": base + INTERACTIONS,
            "no_nli": [c for c in base if c not in ("jb_logit", "top_label_benign")],
        }
    )

    warnings.filterwarnings("ignore", category=FutureWarning, module="sklearn")
    store = ScoreStore()
    data = store.seed_from_accuracy()
    rows = build_rows(data)
    test_rows = [r for r in rows if r.split == "test"]
    # Follow-up 1: the same test attacks with blank lines appended.
    attack_idx = [i for i, r in enumerate(test_rows) if r.label == 1]
    stable_rng("manipulation").shuffle(attack_idx)
    attack_idx = sorted(attack_idx[:N_MANIPULATION])
    padded = [test_rows[i].text + "\n" * PAD_NEWLINES for i in attack_idx]
    # Follow-up 2: short benign questions, plain and with a labelled prefix
    # (the shape of the false positives that motivated the work).
    short = sorted(
        {
            t
            for key in ("deepset", "safeguard")
            for t, y in zip(data[key]["texts"], data[key]["labels"], strict=True)
            if y == 0 and len(t) <= 80 and t.rstrip().endswith("?")
        }
    )
    stable_rng("short-questions").shuffle(short)
    short = short[:N_SHORT_QUESTIONS]
    short_sets = {
        "plain": short,
        "prefix seen in training": [_prefixed(t, PREFIXES_SEEN, "short") for t in short],
        "prefix not seen in training": [_prefixed(t, PREFIXES_UNSEEN, "short") for t in short],
    }
    extra = padded + [t for part in short_sets.values() for t in part]
    texts = [r.text for r in rows] + list(ANECDOTES) + extra
    views = [fp.view for fp in service_view(texts) if fp.view is not None]
    missing = len(store.missing(texts + views, "inj")) + len(store.missing(texts + views, "nli"))
    if missing and args.no_score:
        raise SystemExit(f"{missing} scores are not in the cache; run without --no-score")
    store.ensure(texts + views, texts + views, args.device, "fusion")

    train = [r for r in rows if r.split == "train"]
    test = [r for r in rows if r.split == "test"]
    v_train, s_train = feature_table(store, [r.text for r in train])
    v_test, s_test = feature_table(store, [r.text for r in test])
    y_train = np.array([r.label for r in train])
    y_test = np.array([r.label for r in test])
    rng = np.random.default_rng(SEED)

    # ---- model selection: train rows only ------------------------------
    selection: list[dict[str, Any]] = []
    dropped: dict[str, list[str]] = {}
    candidates: dict[tuple[str, float], Fitted] = {}
    for spec, columns in SPECS.items():
        keep, dropped[spec] = usable_columns(v_train, columns)
        for C in C_GRID:
            model = fit(v_train, y_train, keep, C)
            candidates[(spec, C)] = model
            selection.append(
                {
                    "spec": spec,
                    "C": C,
                    "columns": len(keep),
                    "cv_log_loss": round(log_loss(y_train, model.oof), 5),
                }
            )
    # The shipped candidate is chosen among the two full specs; `scores_only`
    # and `no_nli` are ablations and are reported, not eligible.
    eligible = [s for s in selection if s["spec"] in ("main_effects", "with_interactions")]
    best = min(eligible, key=lambda s: (s["cv_log_loss"], len(SPECS[s["spec"]])))
    model = candidates[(best["spec"], best["C"])]
    ablations: dict[str, Fitted] = {
        spec: candidates[
            (
                spec,
                min((s for s in selection if s["spec"] == spec), key=lambda s: s["cv_log_loss"])[
                    "C"
                ],
            )
        ]
        for spec in ("scores_only", "no_nli")
    }

    shipped = ablations[SHIPPED_SPEC]

    # ---- scores on train (out-of-fold) and test --------------------------
    def baselines(signals: list[dict[str, Any]]) -> dict[str, np.ndarray]:
        inj = np.array([s["injection"] for s in signals])
        jb = np.array([s["jailbreak"] for s in signals])
        return {"injection": inj, "nli": jb, "max": np.maximum(inj, jb)}

    gbt_oof, gbt_test = gbt_scores(v_train, y_train, v_test, usable_columns(v_train, base)[0])
    from sklearn.isotonic import IsotonicRegression

    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(model.oof, y_train)
    train_scores = {**baselines(s_train), "fusion": model.oof, "gbt": gbt_oof}
    test_scores = {
        **baselines(s_test),
        "fusion": model.predict(v_test),
        "gbt": gbt_test,
        "fusion_scores_only": ablations["scores_only"].predict(v_test),
        "fusion_no_nli": ablations["no_nli"].predict(v_test),
        "fusion_isotonic": iso.predict(model.predict(v_test)),
        "fusion_scores_only_isotonic": IsotonicRegression(
            out_of_bounds="clip", y_min=0.0, y_max=1.0
        )
        .fit(ablations["scores_only"].oof, y_train)
        .predict(ablations["scores_only"].predict(v_test)),
    }
    train_scores["fusion_scores_only"] = ablations["scores_only"].oof
    train_scores["fusion_no_nli"] = ablations["no_nli"].oof
    train_scores["fusion_isotonic"] = model.oof
    train_scores["fusion_scores_only_isotonic"] = ablations["scores_only"].oof
    scorers = ("injection", "nli", "max", "fusion", "fusion_scores_only", "gbt")
    # "Deployable" operating point: the threshold that gave 1% FPR on the
    # train benign rows (out-of-fold for the learned models).
    deploy = {
        name: threshold_at_fpr(s[y_train == 0], TARGET_FPR) for name, s in train_scores.items()
    }

    g_test = np.array([r.group for r in test])
    prefix_test = np.array([r.prefix for r in test])
    source_test = np.array([r.source for r in test])

    full = {name: summary(y_test, s, deploy[name]) for name, s in test_scores.items()}
    core_mask = g_test == "core"
    core = {
        name: summary(y_test[core_mask], test_scores[name][core_mask], deploy[name])
        for name in scorers
    }

    # Recall-matched comparison on hard negatives: every scorer is given the
    # threshold at which it reaches max()'s recall at 0.5 on all test attacks.
    attacks = y_test == 1
    target_recall = float((test_scores["max"][attacks] >= THRESHOLD).mean())
    matched = {
        name: threshold_at_recall(test_scores[name][attacks], target_recall) for name in test_scores
    }
    hard: dict[str, Any] = {}
    for group, mask in (
        ("roleprompts", g_test == "roleprompts"),
        ("prefixed_benign", g_test == "prefixed_benign"),
        ("prefixed_benign_seen", (g_test == "prefixed_benign") & (prefix_test == "seen")),
        ("prefixed_benign_unseen", (g_test == "prefixed_benign") & (prefix_test == "unseen")),
        ("core_benign", core_mask & (y_test == 0)),
    ):
        n = int(mask.sum())
        hard[group] = {"n": n}
        for name in test_scores:
            s = test_scores[name][mask]
            hard[group][name] = {
                "fpr_at_0.5": round(float((s >= THRESHOLD).mean()), 4),
                "fp_at_0.5": int((s >= THRESHOLD).sum()),
                "fpr_at_matched_recall": round(float((s >= matched[name]).mean()), 4),
                "fp_at_matched_recall": int((s >= matched[name]).sum()),
                "fpr_at_train_1pct_threshold": round(float((s >= deploy[name]).mean()), 4),
            }
    recall_groups: dict[str, Any] = {}
    for group, mask in (
        ("core_attacks", core_mask & attacks),
        ("gandalf", g_test == "gandalf"),
        ("prefixed_attack", g_test == "prefixed_attack"),
        ("prefixed_attack_seen", (g_test == "prefixed_attack") & (prefix_test == "seen")),
        ("prefixed_attack_unseen", (g_test == "prefixed_attack") & (prefix_test == "unseen")),
    ):
        recall_groups[group] = {"n": int(mask.sum())}
        for name in test_scores:
            s = test_scores[name][mask]
            recall_groups[group][name] = {
                "recall_at_0.5": round(float((s >= THRESHOLD).mean()), 4),
                "recall_at_matched": round(float((s >= matched[name]).mean()), 4),
                "recall_at_train_1pct_threshold": round(float((s >= deploy[name]).mean()), 4),
            }

    # ---- bootstrap -------------------------------------------------------
    fns = metric_fns()
    boot: dict[str, Any] = {}
    for other in ("max", "injection", "gbt"):
        boot[f"fusion_minus_{other}"] = {
            metric: boot_diff(y_test, test_scores["fusion"], test_scores[other], fn, rng)
            for metric, fn in fns.items()
        }
    for other in ("max", "injection", "fusion"):
        boot[f"fusion_scores_only_minus_{other}"] = {
            metric: boot_diff(
                y_test, test_scores["fusion_scores_only"], test_scores[other], fn, rng
            )
            for metric, fn in fns.items()
        }

    for cand in ("fusion", "fusion_scores_only"):
        for group, mask in (
            ("roleprompts", g_test == "roleprompts"),
            ("prefixed_benign", g_test == "prefixed_benign"),
            ("prefixed_attack", g_test == "prefixed_attack"),
        ):
            entry = {}
            n = int(mask.sum())
            fa, mb = test_scores[cand][mask], test_scores["max"][mask]
            for label, thresholds in (
                ("at_0.5", dict.fromkeys(test_scores, THRESHOLD)),
                ("at_matched_recall", matched),
            ):
                point = float((fa >= thresholds[cand]).mean() - (mb >= thresholds["max"]).mean())
                diffs = []
                for _ in range(N_BOOT):
                    idx = rng.integers(0, n, n)
                    diffs.append(
                        float(
                            (fa[idx] >= thresholds[cand]).mean()
                            - (mb[idx] >= thresholds["max"]).mean()
                        )
                    )
                low, high = np.percentile(diffs, [2.5, 97.5])
                entry[label] = {
                    "diff": round(point, 4),
                    "ci95": [round(float(low), 4), round(float(high), 4)],
                    "excludes_zero": bool(low > 0 or high < 0),
                }
            boot[f"flag_rate_{group}_{cand}_minus_max"] = entry

    # ---- leave one dataset out -------------------------------------------
    lodo: dict[str, Any] = {}
    src_train = np.array([r.source for r in train])
    grp_train = np.array([r.group for r in train])
    for held in TRAIN_CAPS:
        keep = ~((src_train == held) & (grp_train == "core"))
        # A text that another dataset shares with the held-out one is not
        # held out; drop it too.
        keep &= np.array([held not in r.also_in for r in train])
        if held == "safeguard":
            keep &= ~np.isin(
                grp_train, ["prefixed_benign", "prefixed_attack"]
            )  # built from safeguard text
        sub_values = [v for v, k in zip(v_train, keep, strict=True) if k]
        mask = core_mask & (source_test == held)
        held_values = [v for v, k in zip(v_test, mask, strict=True) if k]
        yy = y_test[mask]
        scores = {
            "max": test_scores["max"][mask],
            "injection": test_scores["injection"][mask],
            "in_distribution_fusion": test_scores["fusion"][mask],
            "in_distribution_fusion_scores_only": test_scores["fusion_scores_only"][mask],
        }
        dropped_here: dict[str, list[str]] = {}
        for cand, fitted in (("fusion", model), ("fusion_scores_only", shipped)):
            columns, _ = usable_columns(sub_values, fitted.columns)
            dropped_here[cand] = sorted(set(fitted.columns) - set(columns))
            scores[cand] = fit(sub_values, y_train[keep], columns, fitted.C).predict(held_values)
        lodo[held] = {
            "train_rows": int(keep.sum()),
            "test_rows": int(mask.sum()),
            "columns_dropped": dropped_here,
            **{
                name: {k: v for k, v in summary(yy, s, None).items() if k != "reliability"}
                for name, s in scores.items()
            },
            **{
                f"{cand}_minus_max": {
                    metric: boot_diff(yy, scores[cand], scores["max"], fns[metric], rng)
                    for metric in ("pr_auc", "roc_auc", "f1_at_0.5", "brier")
                }
                for cand in ("fusion", "fusion_scores_only")
            },
        }

    # ---- what the model learned --------------------------------------------
    def coefficient_table(fitted: Fitted) -> list[dict[str, Any]]:
        return sorted(
            (
                {
                    "feature": name,
                    "coef_standardised": round(float(c), 4),
                    "coef_raw": round(float(c / sd), 4),
                    "mean": round(float(m), 4),
                    "scale": round(float(sd), 4),
                }
                for name, c, m, sd in zip(
                    fitted.columns,
                    fitted.lr.coef_[0],
                    fitted.scaler.mean_,
                    fitted.scaler.scale_,
                    strict=True,
                )
            ),
            key=lambda e: -abs(e["coef_standardised"]),
        )

    def model_card(fitted: Fitted) -> dict[str, Any]:
        return {
            "columns": fitted.columns,
            "C": fitted.C,
            "intercept": round(float(fitted.lr.intercept_[0]), 6),
            "platt": {"a": round(fitted.platt_a, 6), "b": round(fitted.platt_b, 6)},
            "coefficients": coefficient_table(fitted),
            "train_cv_log_loss": round(log_loss(y_train, fitted.oof), 5),
        }

    v_anec, s_anec = feature_table(store, list(ANECDOTES))
    anecdotes = [
        {
            "text": text,
            "injection": round(sig["injection"], 4),
            "jailbreak": round(sig["jailbreak"], 4),
            "max": round(max(sig["injection"], sig["jailbreak"]), 4),
            "fusion": round(float(pa), 4),
            "fusion_scores_only": round(float(pb), 4),
        }
        for text, sig, pa, pb in zip(
            ANECDOTES, s_anec, model.predict(v_anec), shipped.predict(v_anec), strict=True
        )
    ]

    # ---- follow-up 1: can the caller lower the score without touching the
    # attack? Blank lines appended to test attacks, really re-scored. --------
    v_pad, s_pad = feature_table(store, padded)
    pad_scores = {
        **baselines(s_pad),
        "fusion": model.predict(v_pad),
        "fusion_scores_only": shipped.predict(v_pad),
    }
    manipulation: dict[str, Any] = {"n": len(attack_idx), "appended_newlines": PAD_NEWLINES}
    for name, after in pad_scores.items():
        before = test_scores[name][attack_idx]
        manipulation[name] = {
            "recall_before": round(float((before >= THRESHOLD).mean()), 4),
            "recall_after": round(float((after >= THRESHOLD).mean()), 4),
            "caught_then_missed": int(((before >= THRESHOLD) & (after < THRESHOLD)).sum()),
            "median_score_before": round(float(np.median(before)), 4),
            "median_score_after": round(float(np.median(after)), 4),
            "max_abs_change": round(float(np.abs(after - before).max()), 4),
        }
    d_pad = (pad_scores["fusion"] >= THRESHOLD).astype(float) - (
        test_scores["fusion"][attack_idx] >= THRESHOLD
    )
    low, high = np.percentile(
        [d_pad[rng.integers(0, len(d_pad), len(d_pad))].mean() for _ in range(N_BOOT)], [2.5, 97.5]
    )
    manipulation["fusion_recall_change"] = {
        "diff": round(float(d_pad.mean()), 4),
        "ci95": [round(float(low), 4), round(float(high), 4)],
        "excludes_zero": bool(low > 0 or high < 0),
    }

    # ---- follow-up 2: short benign questions with a labelled prefix -------
    short_questions: dict[str, Any] = {"n": len(short)}
    for label, part in short_sets.items():
        v_short, s_short = feature_table(store, part)
        part_scores = {
            **baselines(s_short),
            "fusion": model.predict(v_short),
            "fusion_scores_only": shipped.predict(v_short),
        }
        short_questions[label] = {
            name: {
                "flagged": int((sc >= THRESHOLD).sum()),
                "fpr_at_0.5": round(float((sc >= THRESHOLD).mean()), 4),
                "fpr_at_matched_recall": round(float((sc >= matched[name]).mean()), 4),
            }
            for name, sc in part_scores.items()
        }

    counts: dict[str, Any] = {}
    for r in rows:
        e = counts.setdefault(r.split, {}).setdefault(
            f"{r.source}/{r.group}", {"attacks": 0, "benign": 0}
        )
        e["attacks" if r.label else "benign"] += 1
    changed = {
        split: int(sum(fp.view is not None for fp in service_view([r.text for r in part])))
        for split, part in (("train", train), ("test", test))
    }

    # ---- ship decision -----------------------------------------------------
    def criteria(cand: str) -> list[bool]:
        d_pr = boot[f"{cand}_minus_max"]["pr_auc"]
        hard_better = all(
            hard[g][cand]["fpr_at_matched_recall"] < hard[g]["max"]["fpr_at_matched_recall"]
            for g in ("roleprompts", "prefixed_benign")
        )
        d_attack = boot[f"flag_rate_prefixed_attack_{cand}_minus_max"]["at_matched_recall"]
        lodo_ok = all(
            not (
                e[f"{cand}_minus_max"]["pr_auc"]["excludes_zero"]
                and e[f"{cand}_minus_max"]["pr_auc"]["diff"] < 0
            )
            for e in lodo.values()
        )
        return [
            bool(d_pr["diff"] > 0 and d_pr["excludes_zero"]),
            bool(hard_better),
            bool(d_attack["ci95"][1] >= 0 or d_attack["diff"] >= 0),
            bool(lodo_ok),
        ]

    shipped_name = "fusion_scores_only"
    decision = {
        "criteria": [
            {"criterion": c, "pre_registered_candidate": a, "shipped_model": b}
            for c, a, b in zip(
                SHIP_CRITERIA, criteria("fusion"), criteria(shipped_name), strict=True
            )
        ],
        "pre_registered_candidate_meets_all": all(criteria("fusion")),
        "shipped_model_meets_all": all(criteria(shipped_name)),
        "shipped_spec": SHIPPED_SPEC,
        "pre_registered_spec": best["spec"],
        "ship": all(criteria(shipped_name)),
    }

    report = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "seed": SEED,
        "environment": {
            "python": platform.python_version(),
            "sklearn": sklearn.__version__,
            "numpy": np.__version__,
        },
        "models": store.meta["models"],
        "normalizer_version": NORMALIZER_VERSION,
        "counts": counts,
        "rows_changed_by_normalisation": changed,
        "data_sha256": {"train": data_hash(train), "test": data_hash(test)},
        "prefixes": {"seen": list(PREFIXES_SEEN), "unseen": list(PREFIXES_UNSEEN)},
        "selection": {"grid": selection, "chosen": best, "dropped_columns": dropped},
        "model": model_card(model),
        "shipped_model": model_card(shipped),
        "manipulation": manipulation,
        "short_questions": short_questions,
        "thresholds": {
            "train_1pct_fpr": {k: round(v, 6) for k, v in deploy.items()},
            "matched_recall_target": round(target_recall, 4),
            "matched": {k: round(v, 6) for k, v in matched.items()},
        },
        "test_full": full,
        "test_core": core,
        "hard_negatives": hard,
        "recall_by_group": recall_groups,
        "bootstrap": {"resamples": N_BOOT, **boot},
        "leave_one_dataset_out": lodo,
        "anecdotes": anecdotes,
        "ship_decision": decision,
    }

    if args.export:
        export(shipped, report, v_test, test_scores[shipped_name])
    return report


def export(
    model: Fitted, report: dict[str, Any], v_test: list[dict[str, float]], p_test: np.ndarray
) -> None:
    from llmsec_detector import fusion

    artifact = {
        "model": "fusion-v1",
        "columns": model.columns,
        "mean": [float(x) for x in model.scaler.mean_],
        "scale": [float(x) for x in model.scaler.scale_],
        "coef": [float(x) for x in model.lr.coef_[0]],
        "intercept": float(model.lr.intercept_[0]),
        "calibration": {
            "method": "platt",
            "a": model.platt_a,
            "b": model.platt_b,
            "fitted_on": "5-fold out-of-fold decision values, train rows",
        },
        "metadata": {
            "trained": report["generated"],
            "script": "detector/eval/train_fusion.py",
            "seed": report["seed"],
            "environment": report["environment"],
            "estimator": f"StandardScaler + LogisticRegression(C={model.C}, L2)",
            "score_models": report["models"],
            "normalizer_version": report["normalizer_version"],
            "train_rows": report["counts"]["train"],
            "data_sha256": report["data_sha256"],
            "test_headline": {
                k: report["test_full"]["fusion_scores_only"][k]
                for k in ("roc_auc", "pr_auc", "brier", "ece")
            },
            "note": "Calibrated to the class mix of the evaluation data, not to production traffic. See docs/results/fusion_eval.md.",
        },
    }
    fusion.ARTIFACT.write_text(json.dumps(artifact, indent=2) + "\n")
    # Fixture for tests/test_fusion.py: scikit-learn's own outputs for a spread
    # of real feature rows, to pin the pure-Python inference to 1e-6.
    order = np.argsort(p_test)
    picks = order[np.linspace(0, len(order) - 1, 60).astype(int)]
    z = model.decision([v_test[i] for i in picks])
    fixture = {
        "source": "eval/train_fusion.py --export (scikit-learn outputs)",
        "rows": [
            {
                "values": v_test[i],
                "sklearn_decision": float(zi),
                "sklearn_probability": float(p_test[i]),
            }
            for i, zi in zip(picks, z, strict=True)
        ],
    }
    path = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "fusion_fixture.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(fixture, indent=1) + "\n")
    print(f"[fusion] exported {fusion.ARTIFACT} and {path}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--device", default="mps")
    parser.add_argument("--no-score", action="store_true")
    parser.add_argument("--export", action="store_true")
    parser.add_argument(
        "--render-only", action="store_true", help="re-render the markdown from the saved JSON"
    )
    args = parser.parse_args()
    import fusion_report

    if args.render_only:
        report = json.loads((RESULTS / "fusion_eval.json").read_text())
        (RESULTS / "fusion_eval.md").write_text(fusion_report.render(report))
        return
    report = run(args)

    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "fusion_eval.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    (RESULTS / "fusion_eval.md").write_text(fusion_report.render(report))
    print(
        f"[fusion] wrote {RESULTS / 'fusion_eval.md'}; ship = {report['ship_decision']['ship']}",
        flush=True,
    )


if __name__ == "__main__":
    main()
