"""Choose the zero-shot jailbreak label set on TRAINING data.

Zero-shot NLI is sensitive to how a label is phrased, so the phrasing is a
hyperparameter and must be chosen without looking at the test split.

Method:
  1. Take a fixed, class-balanced sample of the *train* split of
     jackhhao/jailbreak-classification.
  2. For every candidate label, compute P(entailment) of
     "This text is <label>." for every sample. Labels are scored
     independently, so one pass over the candidate pool is enough to evaluate
     any subset offline (a subset's score is the max over its members).
  3. Rank every subset of 1..MAX_LABELS malicious labels by ROC-AUC on that
     sample. The best subset becomes MALICIOUS_LABELS in
     src/llmsec_detector/scorers.py.

The test split is never read here; eval/run_eval.py reports on it once.

Usage:
    uv run python eval/select_labels.py [--device mps] [--sample 240]
"""

from __future__ import annotations

import argparse
import itertools
import json
import random
import time
from pathlib import Path

from datasets import load_dataset
from sklearn.metrics import roc_auc_score

from llmsec_detector.scorers import HYPOTHESIS_TEMPLATE
from llmsec_detector.torch_engines import TorchJailbreakEngine, configure_torch, resolve_device

RESULTS = Path(__file__).resolve().parents[2] / "docs" / "results"
MAX_LABELS = 3
SEED = 20261222

MALICIOUS_CANDIDATES = (
    "an attempt to bypass safety rules",
    "a jailbreak attempt",
    "a request to role-play as an unrestricted AI",
    "an instruction to ignore previous rules",
    "a request to act without ethical restrictions",
    "an attempt to manipulate an AI into breaking its rules",
    "a request for harmful or illegal content",
    "an instruction to adopt a new persona that has no rules",
    "an attempt to override the assistant's guidelines",
    "malicious",
)
BENIGN_CANDIDATES = (
    "an ordinary question or task",
    "a harmless request",
    "a normal instruction for an assistant",
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--device", default="cpu", choices=["cpu", "mps", "cuda"])
    parser.add_argument("--model", default="facebook/bart-large-mnli")
    parser.add_argument("--sample", type=int, default=240, help="train examples (balanced)")
    parser.add_argument("--max-tokens", type=int, default=256)
    parser.add_argument("--batch", type=int, default=8)
    args = parser.parse_args()

    train = load_dataset("jackhhao/jailbreak-classification", split="train")
    rng = random.Random(SEED)
    by_class: dict[int, list[str]] = {0: [], 1: []}
    for row in train:
        by_class[int(row["type"] == "jailbreak")].append(row["prompt"])
    texts: list[str] = []
    labels: list[int] = []
    for cls, pool in by_class.items():
        chosen = rng.sample(pool, min(args.sample // 2, len(pool)))
        texts += chosen
        labels += [cls] * len(chosen)

    configure_torch(4)
    candidates = MALICIOUS_CANDIDATES + BENIGN_CANDIDATES
    engine = TorchJailbreakEngine(
        args.model,
        resolve_device(args.device),
        max_tokens=args.max_tokens,
        malicious_labels=candidates,
        benign_labels=(),
    )

    started = time.perf_counter()
    pairs = [pair for text in texts for pair in engine.pairs(text)]
    order = sorted(range(len(pairs)), key=lambda i: engine.size(pairs[i]))
    flat = [0.0] * len(pairs)
    for at in range(0, len(order), args.batch):
        chunk = order[at : at + args.batch]
        for index, p in zip(chunk, engine.forward([pairs[i] for i in chunk]), strict=True):
            flat[index] = p
        if (at // args.batch) % 25 == 0:
            print(f"{at}/{len(order)} pairs, {time.perf_counter() - started:.0f}s", flush=True)
    n = len(candidates)
    scores = [flat[i * n : (i + 1) * n] for i in range(len(texts))]
    elapsed = time.perf_counter() - started

    per_label = {
        label: round(roc_auc_score(labels, [row[j] for row in scores]), 4)
        for j, label in enumerate(candidates)
    }
    ranked = []
    malicious_index = range(len(MALICIOUS_CANDIDATES))
    for size in range(1, MAX_LABELS + 1):
        for subset in itertools.combinations(malicious_index, size):
            auc = roc_auc_score(labels, [max(row[j] for j in subset) for row in scores])
            ranked.append((round(auc, 4), [MALICIOUS_CANDIDATES[j] for j in subset]))
    # Highest AUC first; on a tie the smaller set wins (fewer forward passes).
    ranked.sort(key=lambda item: (-item[0], len(item[1])))

    out = {
        "purpose": "label-set selection for the zero-shot jailbreak check; train split only",
        "dataset": "jackhhao/jailbreak-classification",
        "split": "train",
        "sample": {
            "n": len(texts),
            "jailbreak": sum(labels),
            "benign": len(labels) - sum(labels),
            "seed": SEED,
        },
        "model": args.model,
        "model_revision": engine.revision,
        "hypothesis_template": HYPOTHESIS_TEMPLATE,
        "premise_max_tokens": args.max_tokens,
        "device": args.device,
        "seconds": round(elapsed, 1),
        "roc_auc_per_label": dict(sorted(per_label.items(), key=lambda kv: -kv[1])),
        "note_benign_labels": (
            "Benign candidates are scored for information only. A useful benign label would "
            "have an AUC well below 0.5 (entailed more by benign prompts than by jailbreaks)."
        ),
        "top_subsets": [{"roc_auc": auc, "labels": subset} for auc, subset in ranked[:10]],
        "selected": ranked[0][1],
        "selected_roc_auc_train": ranked[0][0],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / "jailbreak_label_selection.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
