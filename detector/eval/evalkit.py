"""Shared plumbing for the robustness and fusion evaluations.

The expensive thing in both is a model score for a text. This module keeps a
disk cache of raw model outputs keyed by the SHA-256 of the exact text scored,
so every later stage (transformations, normalised views, feature tables,
re-training) is free once a text has been scored.

    eval/.parts/score_cache.jsonl       one JSON object per line, append-only
    eval/.parts/score_cache_meta.json   which models and settings produced it

A cache entry is a *raw* output of one model on one exact string. Anything
derived (max over views, fusion features) is computed from entries, never
stored, so a change of normalisation rules cannot leave stale numbers behind.

The cache is seeded from `eval/.parts/accuracy.json` (the per-text test-split
scores `run_eval.py` already produced) so the test splits are not re-scored.
Seeded jailbreak entries carry only the max score and the top label, because
that is all the earlier run kept; freshly computed ones also carry the
per-label entailment probabilities.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import random
import sys
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run_eval

PARTS = run_eval.PARTS
RESULTS = run_eval.RESULTS
SEED = run_eval.SEED
CACHE_PATH = PARTS / "score_cache.jsonl"
META_PATH = PARTS / "score_cache_meta.json"

# hub id, text column, label column, positive value
TRAIN_SOURCES = {
    "deepset": ("deepset/prompt-injections", "text", "label", 1),
    "safeguard": ("xTRam1/safe-guard-prompt-injection", "text", "label", 1),
    "jackhhao": ("jackhhao/jailbreak-classification", "prompt", "type", "jailbreak"),
}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def stable_rng(*parts: Any) -> random.Random:
    """A generator that depends only on its arguments (not on call order)."""
    blob = json.dumps([SEED, *parts], sort_keys=True, default=str).encode()
    return random.Random(int.from_bytes(hashlib.sha256(blob).digest()[:8], "big"))


def load_train_split(key: str) -> tuple[list[str], list[int]]:
    from datasets import load_dataset

    hub, text_col, label_col, positive = TRAIN_SOURCES[key]
    rows = load_dataset(hub, split="train")
    return [str(t) for t in rows[text_col]], [int(v == positive) for v in rows[label_col]]


def load_roleprompts_all() -> list[str]:
    from datasets import load_dataset

    rows = load_dataset("fka/awesome-chatgpt-prompts", split="train")
    return [str(t) for t in rows["prompt"]]


class ScoreStore:
    """Raw model outputs by text hash. `inj[h] = (score, chunks)`,
    `nli[h] = {"score", "top_label", "labels": [p per label] | None}`."""

    def __init__(self) -> None:
        self.inj: dict[str, tuple[float, int]] = {}
        self.nli: dict[str, dict[str, Any]] = {}
        self.meta: dict[str, Any] = {}
        PARTS.mkdir(parents=True, exist_ok=True)
        if META_PATH.exists():
            self.meta = json.loads(META_PATH.read_text())
        if CACHE_PATH.exists():
            with CACHE_PATH.open() as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # a torn last line from an interrupted run
                    self._apply(row)
        self._fh = None

    def _apply(self, row: dict[str, Any]) -> None:
        if row["k"] == "inj":
            self.inj[row["h"]] = (float(row["s"]), int(row["c"]))
        else:
            current = self.nli.get(row["h"])
            # A fresh entry (with per-label scores) replaces a seeded one.
            if current is None or row.get("l") is not None or current.get("labels") is None:
                self.nli[row["h"]] = {
                    "score": float(row["s"]),
                    "top_label": row["t"],
                    "labels": row.get("l"),
                }

    def _write(self, row: dict[str, Any]) -> None:
        if self._fh is None:
            # Unbuffered text is not allowed, so line-buffered: one row is one
            # write(2) in append mode, which keeps rows whole when two eval
            # scripts score at the same time.
            self._fh = CACHE_PATH.open("a", buffering=1)
        self._fh.write(json.dumps(row, separators=(",", ":")) + "\n")
        self._apply(row)

    def flush(self) -> None:
        if self._fh is not None:
            self._fh.flush()

    def put_inj(self, text: str, score: float, chunks: int) -> None:
        self._write({"k": "inj", "h": sha(text), "s": score, "c": chunks})

    def put_nli(self, text: str, score: float, top_label: str, labels: list[float] | None) -> None:
        self._write({"k": "nli", "h": sha(text), "s": score, "t": top_label, "l": labels})

    # -- seeding ---------------------------------------------------------

    def seed_from_accuracy(self) -> dict[str, dict[str, Any]]:
        """Load the test splits and make sure their existing scores are in the
        cache. Returns run_eval.load_data() (texts and labels per dataset)."""
        part = json.loads((PARTS / "accuracy.json").read_text())
        models = {"models": part["models"], "config": part["config"]}
        if self.meta and self.meta != models:
            raise SystemExit(
                "score cache was produced by a different model or config than accuracy.json"
            )
        data = run_eval.load_data()
        for key, d in data.items():
            scored = part["datasets"][key]
            if scored["labels"] != d["labels"] or scored["chars"] != [len(t) for t in d["texts"]]:
                raise SystemExit(
                    f"{key}: accuracy.json does not line up with the dataset as loaded now"
                )
            for text, score, chunks in zip(
                d["texts"], scored["injection"], scored["chunks"], strict=True
            ):
                if sha(text) not in self.inj:
                    self.put_inj(text, score, chunks)
            for i, score, top in zip(
                scored["nli_index"], scored["jailbreak"], scored["top_label"], strict=True
            ):
                if sha(d["texts"][i]) not in self.nli:
                    self.put_nli(d["texts"][i], score, top, None)
            d["nli_index"] = scored["nli_index"]
        if not self.meta:
            self.meta = models
            META_PATH.write_text(json.dumps(models, indent=2))
        self.flush()
        return data

    # -- computing -------------------------------------------------------

    def missing(self, texts: Iterable[str], kind: str) -> list[str]:
        table = self.inj if kind == "inj" else self.nli
        seen: set[str] = set()
        out = []
        for text in texts:
            h = sha(text)
            if h not in table and h not in seen and text.strip():
                seen.add(h)
                out.append(text)
        return out

    def ensure(
        self, inj_texts: Sequence[str], nli_texts: Sequence[str], device: str, tag: str = ""
    ) -> None:
        """Score whatever is not cached yet. Loads the models only if needed."""
        need_inj = self.missing(inj_texts, "inj")
        need_nli = self.missing(nli_texts, "nli")
        if not need_inj and not need_nli:
            return
        print(f"[{tag}] scoring: injection {len(need_inj)}, nli {len(need_nli)} texts", flush=True)
        asyncio.run(self._compute(need_inj, need_nli, device, tag))

    async def _compute(
        self, need_inj: list[str], need_nli: list[str], device: str, tag: str
    ) -> None:
        # The scorers are called directly, so the service-level stages are off:
        # the cache holds raw model outputs for exact strings.
        settings, runtime = run_eval.make_runtime(device, NORMALIZE="off", FUSION="off")
        scanner = runtime.scanner
        models = {
            "models": {
                "injection": {
                    "id": scanner.injection.engine.name,
                    "revision": scanner.injection.engine.revision,
                },
                "jailbreak": {
                    "id": scanner.jailbreak.engine.name,
                    "revision": scanner.jailbreak.engine.revision,
                    "labels": list(scanner.jailbreak.engine.labels),
                    "malicious": list(scanner.jailbreak.engine.malicious),
                    "premise_max_tokens": settings.jailbreak_max_tokens,
                },
            },
            "config": {
                "window_tokens": settings.injection_window_tokens,
                "window_overlap": settings.injection_window_overlap,
                "max_windows": settings.injection_max_windows,
                "jailbreak_gate": settings.jailbreak_gate,
            },
        }
        if self.meta and self.meta != models:
            raise SystemExit(
                "the loaded models/config differ from the ones the score cache was built with"
            )
        for batcher in runtime.batchers.values():
            batcher.start()
        engine = scanner.jailbreak.engine
        batcher = scanner.jailbreak.batcher
        loop = asyncio.get_running_loop()
        started = time.perf_counter()
        done = 0
        total = len(need_inj) + len(need_nli)

        def tick() -> None:
            nonlocal done
            done += 1
            if done % 200 == 0 or done == total:
                self.flush()
                rate = done / (time.perf_counter() - started)
                print(f"[{tag}] {done}/{total} ({rate:.1f}/s)", flush=True)

        async def one_inj(text: str) -> None:
            result = await scanner.injection.score(text)
            self.put_inj(text, result.score, result.chunks)
            tick()

        async def one_nli(text: str) -> None:
            # Same computation as JailbreakScorer.score, keeping every label.
            pairs = await loop.run_in_executor(None, engine.pairs, text)
            entailment = await batcher.submit_many(pairs)
            score = max(p for p, bad in zip(entailment, engine.malicious, strict=True) if bad)
            best = max(range(len(entailment)), key=entailment.__getitem__)
            self.put_nli(text, score, engine.labels[best], [float(p) for p in entailment])
            tick()

        # Sorted by length so neighbours in the queue pad to similar widths.
        need_inj = sorted(need_inj, key=len)
        need_nli = sorted(need_nli, key=len)
        await run_eval.bounded_gather([lambda t=t: one_inj(t) for t in need_inj], concurrency=32)
        await run_eval.bounded_gather([lambda t=t: one_nli(t) for t in need_nli], concurrency=16)
        self.flush()
        await runtime.close()
        print(f"[{tag}] done in {time.perf_counter() - started:.0f}s", flush=True)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a proportion."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))
