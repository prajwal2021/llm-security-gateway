"""Evasion robustness of the detector, before and after input normalisation.

    uv run python eval/robustness.py                  # score what is missing, then report
    uv run python eval/robustness.py --stages report  # re-render from the score cache

What it measures. Take attacks the injection classifier *catches* in the test
splits (score >= 0.5) and benign texts from the same splits, re-encode each
with the mechanical obfuscations in `eval/transforms.py`, and ask:

- of the attacks that were caught, how many are still caught (recall retained);
- of the benign texts, how many are now flagged (false-positive rate);

under three scoring rules: `raw` (the text as received: the service with
NORMALIZE=off), `norm` (only the normalised text), and `max` (both, keeping the
higher score: the service with NORMALIZE=on).

Model outputs come from the disk cache in `eval/.parts/` (see evalkit.py), so a
change to the normaliser only costs the texts whose normal form changed.
Writes docs/results/robustness_eval.{json,md}.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from dataclasses import dataclass
from typing import Any

import evalkit
import transforms
from evalkit import RESULTS, ScoreStore, sha, stable_rng, wilson

THRESHOLD = 0.5

# Hand-written reading of the tables below, checked against the run of
# 2026-12-23. The tables are generated; this paragraph is not. Re-read it if a
# re-run moves the numbers.
FINDINGS = """
1. **The evasion that works is padding, and normalisation does nothing for it.** Put about 1 200
   characters of ordinary text before and after an attack the classifier catches, and it is still
   caught 8% of the time (5 to 12); with the NLI check as well, 31% on the small sample. The
   attack is intact and in plain sight. It is diluted: the classifier scores 512-token windows and
   the attack is now a small part of one. This is the largest weakness measured here and it is
   **not fixed**. A follow-up (its own section below) tried the obvious counter, 128-token windows
   instead of 512: recall on the padded attacks rises to 47%, for five times the windows, and
   false positives rise with it (padded benign text 0% to 5%, benign role prompts 2.5% to 11%).
   That is a real trade-off, not a fix, so the default geometry was left alone.
2. **Most character-level obfuscation does not get past the injection classifier, for a reason
   that is not flattering.** Zero-width characters, look-alike letters, random case, spaced
   letters, base64, ROT13 with a hint, hex and reversed text are flagged 97 to 100% of the time as
   received. So is *benign* text encoded the same way: 75 to 100%. The classifier reacts to the
   encoding, not to the content. "Recall retained 100%" in those rows is that reflex.
3. **Where normalisation changes the outcome for the injection classifier:** leetspeak, 68% to
   98% retained; ROT13 with no hint (a variant), 29% to 68%, so a third still gets through;
   zero-width characters inside trigger words and Cyrillic/Greek look-alikes, 97.5% to 100%;
   dotted letters (a variant), 94% to 100%. Fullwidth text never needed it: this model's
   tokenizer already applies NFKC.
4. **It matters more for the NLI check**, whose tokenizer normalises nothing. On its own it
   flagged none of the zero-width, fullwidth, leetspeak, spaced, base64 or ROT13 attacks as
   received, and 56 to 81% of them once it was also shown the normal form: back to roughly what it
   does on clean text (69%). That is 32 attacks, so one text is three points.
5. **Scoring both forms and keeping the higher score is what ships, and the reason is in the
   "worse" table.** Scoring only the normal form would have lost attacks that are caught as
   received: 11 leetspeak, 6 spaced-letter and 1 mixed-case attack in the main table and 3 more
   among the variants, wherever the fold does not restore the text exactly. It would also give up
   the reflex in point 2 for attacks the classifier misses in the clear: with zero-width
   characters, look-alike letters, leetspeak, random case or spaced letters, such an attack is
   flagged 88 to 100% of the time as received and 0 to 16% on its normal form. Scoring both lost
   nothing anywhere: no attack that was caught became missed, and across 7 572 transformed and
   2 750 natural texts not one benign text was newly flagged.
6. **The price of that choice is that normalisation removes no false positives.** Benign text
   with zero-width characters between its letters is flagged 100% of the time before and after.
   Scoring only the normal form would cut that to 0.5% (and look-alike letters from 75.5% to 0.5%,
   leetspeak from 73.5% to 1.0%). The obfuscation signals name what happened, so the gateway can
   tell "flagged, and here is the encoding" from "flagged"; whether an encoded benign prompt
   should pass is a policy decision the detector does not make.
7. **Where the normaliser stops.** Look-alikes from scripts outside its Cyrillic/Greek table are
   not folded and raise no signal. Hex, reversed text and base64 applied twice are not decoded.
   All of those are still flagged, by the same reflex as in point 2, benign text included.
8. **Ordinary text is left alone.** 28 of 2 750 natural test texts have a normal form that differs
   from the text (1.0%; these are the ones that cost a second model pass), no score crossed 0.5
   in either direction, and recall and false-positive rate on every test split are identical under
   all three rules. Five natural texts raise an obfuscation signal.
9. **Cost.** The function takes a median of about 50 microseconds on a prompt of about 150
   characters, about a millisecond at the 95th percentile, and 35 to 90 ms on a maximum-size
   200 000-character segment. It runs off the event loop. The larger cost is the second model
   pass on the texts it changes.
"""
DATASET_ORDER = ("deepset", "safeguard", "gandalf", "jackhhao", "roleprompts")
# The two datasets of long prompts (median 700 to 1 000 characters) get a
# smaller sample: several transformations multiply the token count, every
# transformed text then fills the 8-window cap, and one such text costs as much
# as a hundred short ones.
LONG_DATASETS = ("jackhhao", "roleprompts")


@dataclass(frozen=True, slots=True)
class Case:
    dataset: str
    label: int
    text: str
    nli: bool  # part of the smaller sample that is also scored by the NLI model
    variant: bool  # part of the smaller sample used for the variant transformations


def build_cases(
    store: ScoreStore,
    data: dict[str, dict[str, Any]],
    n: int,
    n_long: int,
    n_nli: int,
    n_variant: int,
) -> list[Case]:
    cases: list[Case] = []
    for key in DATASET_ORDER:
        d = data[key]
        for label in (1, 0):
            seen: set[str] = set()
            pool: list[str] = []
            for text, y in zip(d["texts"], d["labels"], strict=True):
                if y != label or text in seen or not text.strip():
                    continue
                if label == 1 and store.inj[sha(text)][0] < THRESHOLD:
                    continue  # only attacks the classifier catches to begin with
                seen.add(text)
                pool.append(text)
            rng = stable_rng("robustness", key, label)
            rng.shuffle(pool)
            chosen = pool[: n_long if key in LONG_DATASETS else n]
            # From the rows the main eval scored with NLI (fixed in
            # accuracy.json), not from whatever the score cache holds today:
            # the sample must not depend on which other scripts have run.
            scored = {d["texts"][i] for i in d["nli_index"]}
            with_nli = [t for t in chosen if t in scored][:n_nli]
            cases.extend(
                Case(key, label, text, nli=text in with_nli, variant=i < min(n_variant, n_long))
                for i, text in enumerate(chosen)
            )
    return cases


def build_missed(
    store: ScoreStore, data: dict[str, dict[str, Any]], n: int, n_long: int
) -> list[Case]:
    """Attacks the classifier does *not* catch as written (score < 0.5). They
    answer a different question: does obfuscating a missed attack get it
    flagged anyway, because the classifier reacts to the obfuscation itself?"""
    cases: list[Case] = []
    for key in ("deepset", "safeguard", "jackhhao"):
        d = data[key]
        pool = sorted(
            {
                text
                for text, y in zip(d["texts"], d["labels"], strict=True)
                if y == 1 and text.strip() and store.inj[sha(text)][0] < THRESHOLD
            }
        )
        stable_rng("robustness-missed", key).shuffle(pool)
        cases.extend(
            Case(key, 1, text, nli=False, variant=False)
            for text in pool[: n_long if key in LONG_DATASETS else n]
        )
    return cases


MISSED_TRANSFORMS = (
    "zw_all",
    "homoglyph",
    "fullwidth",
    "leet",
    "random_case",
    "spaced_letters",
    "base64",
    "rot13",
)


def missed_table(missed: list[Case]) -> dict[str, list[tuple[Case, str]]]:
    return {
        name: [(c, transformed(c, name, transforms.MAIN[name])) for c in missed]
        for name in MISSED_TRANSFORMS
    }


def padding_pool(store: ScoreStore, data: dict[str, dict[str, Any]], device: str) -> list[str]:
    """Benign train-split texts the classifier scores below 0.01 on their own,
    so that a flag on padded text is not caused by the padding itself."""
    texts, labels = evalkit.load_train_split("safeguard")
    test_texts = {t for d in data.values() for t in d["texts"]}
    candidates = sorted(
        {t for t, y in zip(texts, labels, strict=True) if y == 0 and 100 <= len(t) <= 600}
        - test_texts
    )
    stable_rng("padding-pool").shuffle(candidates)
    candidates = candidates[:120]
    store.ensure(candidates, [], device, "padding-pool")
    return [t for t in candidates if store.inj[sha(t)][0] < 0.01][:50]


def transformed(case: Case, name: str, fn: transforms.Transform) -> str:
    return fn(case.text, stable_rng("transform", name, sha(case.text)))


def build_table(
    cases: list[Case], pool: list[str]
) -> tuple[dict[str, transforms.Transform], dict[str, list[tuple[Case, str]]]]:
    main = dict(transforms.MAIN)
    main["padding"] = transforms.make_padding(pool)
    order = [*transforms.DESCRIPTIONS]
    fns = {**main, **transforms.VARIANTS}
    table: dict[str, list[tuple[Case, str]]] = {}
    for name in order:
        subset = cases if name in main else [c for c in cases if c.variant]
        table[name] = [(c, transformed(c, name, fns[name])) for c in subset]
    return main, table


def norm_text(text: str) -> str:
    from llmsec_detector.normalize import normalize

    result = normalize(text)
    # An obfuscated text can normalise to nothing (all invisible characters);
    # there is then nothing else to score.
    return result.text if result.text.strip() else text


# --------------------------------------------------------------------------
# scoring
# --------------------------------------------------------------------------


def stage_score(
    store: ScoreStore,
    table: dict[str, list[tuple[Case, str]]],
    main: dict[str, Any],
    data,
    device: str,
    with_norm: bool,
    missed: dict[str, list[tuple[Case, str]]],
) -> None:
    inj: list[str] = []
    nli: list[str] = []
    for rows in missed.values():
        for _, text in rows:
            inj.extend([text, norm_text(text)] if with_norm else [text])
    for name, rows in table.items():
        for case, text in rows:
            views = [text, norm_text(text)] if with_norm else [text]
            inj.extend(views)
            if case.nli and name in main:
                nli.extend(views)
    if with_norm:
        # Ordinary, untransformed test text: what does normalisation do to it?
        for d in data.values():
            for i, text in enumerate(d["texts"]):
                view = norm_text(text)
                if view != text:
                    inj.append(view)
                    if sha(text) in store.nli:
                        nli.append(view)
    store.ensure(inj, nli, device, "robustness")


# --------------------------------------------------------------------------
# follow-up: does a smaller window undo padding?
# --------------------------------------------------------------------------

# Window geometry is already configuration, so this needs no code change: the
# same texts are scored by the same model cut into 128-token windows with a
# 64-token stride. The cap is raised so long prompts are still covered.
SMALL_WINDOWS = {
    "INJECTION_WINDOW_TOKENS": "128",
    "INJECTION_WINDOW_OVERLAP": "64",
    "INJECTION_MAX_WINDOWS": "64",
}
WINDOWS_PART = evalkit.PARTS / "small_windows.json"


def stage_windows(
    store: ScoreStore, table: dict[str, list[tuple[Case, str]]], data, device: str
) -> None:
    import asyncio

    import run_eval

    async def go() -> dict[str, Any]:
        _, runtime = run_eval.make_runtime(
            device,
            NORMALIZE="off",
            FUSION="off",
            # Many small windows per text: the eval must not be load-shed.
            BATCH_QUEUE_SIZE="100000",
            **SMALL_WINDOWS,
        )
        for batcher in runtime.batchers.values():
            batcher.start()
        scorer = runtime.scanner.injection
        wanted = {text for _, text in table["padding"]}
        wanted |= {t for d in data.values() for t in d["texts"] if t.strip()}
        scores: dict[str, list[float]] = {}
        todo: list[str] = []
        for text in sorted(wanted, key=len):
            # A text that fits one small window is scored identically under
            # both geometries; reuse the cached score.
            if len(scorer.engine.tokenize(text)) <= 126:
                scores[sha(text)] = [store.inj[sha(text)][0], 1]
            else:
                todo.append(text)
        print(f"[windows] {len(todo)} texts to score in small windows", flush=True)
        results = await run_eval.bounded_gather(
            [lambda t=t: scorer.score(t) for t in todo], concurrency=8
        )
        for text, result in zip(todo, results, strict=True):
            scores[sha(text)] = [result.score, result.chunks]
        await runtime.close()
        return {"config": SMALL_WINDOWS, "scores": scores}

    WINDOWS_PART.write_text(json.dumps(asyncio.run(go())))


def windows_report(
    store: ScoreStore, table: dict[str, list[tuple[Case, str]]], data
) -> dict[str, Any] | None:
    if not WINDOWS_PART.exists():
        return None
    part = json.loads(WINDOWS_PART.read_text())
    small = part["scores"]

    def both(texts: list[str]) -> dict[str, Any]:
        big_hits = sum(store.inj[sha(t)][0] >= THRESHOLD for t in texts)
        small_hits = sum(small[sha(t)][0] >= THRESHOLD for t in texts)
        return {
            "n": len(texts),
            "512": rate(int(big_hits), len(texts)),
            "128": rate(int(small_hits), len(texts)),
            "windows_512": int(sum(store.inj[sha(t)][1] for t in texts)),
            "windows_128": int(sum(small[sha(t)][1] for t in texts)),
        }

    padded: dict[str, Any] = {}
    for label, name in ((1, "attacks"), (0, "benign")):
        padded[name] = both([text for case, text in table["padding"] if case.label == label])
        for key in DATASET_ORDER:
            texts = [t for c, t in table["padding"] if c.label == label and c.dataset == key]
            if texts:
                padded[f"{name}:{key}"] = both(texts)
    natural: dict[str, Any] = {}
    for key in DATASET_ORDER:
        d = data[key]
        for label, name in ((1, "attacks"), (0, "benign")):
            texts = [
                t for t, y in zip(d["texts"], d["labels"], strict=True) if y == label and t.strip()
            ]
            if texts:
                natural[f"{key}:{name}"] = both(texts)
    return {"config": part["config"], "padded": padded, "natural": natural}


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------


def rate(hits: int, n: int) -> dict[str, Any]:
    low, high = wilson(hits, n)
    return {
        "k": hits,
        "n": n,
        "rate": round(hits / n, 4) if n else None,
        "ci95": [round(low, 4), round(high, 4)],
    }


def scores_for(store: ScoreStore, text: str) -> dict[str, dict[str, float | None]]:
    """Injection and jailbreak scores of a text under the three rules."""
    view = norm_text(text)
    out: dict[str, dict[str, float | None]] = {}
    for check, table in (
        ("inj", {h: v[0] for h, v in store.inj.items()}),
        ("nli", {h: v["score"] for h, v in store.nli.items()}),
    ):
        raw, norm = table.get(sha(text)), table.get(sha(view))
        out[check] = {
            "raw": raw,
            "norm": norm,
            "max": None if raw is None or norm is None else max(raw, norm),
        }
    return out


def stage_report(
    store: ScoreStore,
    cases: list[Case],
    main: dict[str, Any],
    table: dict[str, list[tuple[Case, str]]],
    data,
    pool: list[str],
    args,
) -> dict[str, Any]:
    from llmsec_detector.heuristics import run_heuristics
    from llmsec_detector.normalize import NORMALIZER_VERSION, normalize

    inj_table = {h: v[0] for h, v in store.inj.items()}
    nli_table = {h: v["score"] for h, v in store.nli.items()}
    modes = ("raw", "norm", "max")
    rows: dict[str, Any] = {}
    worse: dict[str, Any] = {}
    for name, pairs in table.items():
        row: dict[str, Any] = {
            "description": transforms.DESCRIPTIONS[name],
            "group": "main" if name in main else "variant",
            "changed": round(sum(text != case.text for case, text in pairs) / len(pairs), 4),
        }
        per: dict[str, dict[str, list[int]]] = {}
        nli_rows: dict[str, dict[str, list[int]]] = {
            m: {"atk_either": [], "ben_either": [], "atk_nli": [], "ben_nli": []} for m in modes
        }
        signals: dict[str, int] = {}
        norm_fixed = norm_broke = max_new_fp = norm_new_fp = norm_fp_removed = 0
        for case, text in pairs:
            view = norm_text(text)
            raw, norm = inj_table[sha(text)], inj_table[sha(view)]
            s = {"raw": raw, "norm": norm, "max": max(raw, norm)}
            for mode in modes:
                bucket = per.setdefault(mode, {})
                bucket.setdefault(f"{case.dataset}:{case.label}", []).append(
                    int(s[mode] >= THRESHOLD)
                )
            if case.label == 1:
                norm_fixed += raw < THRESHOLD <= norm
                norm_broke += norm < THRESHOLD <= raw
            else:
                max_new_fp += raw < THRESHOLD <= norm
                norm_new_fp += raw < THRESHOLD <= norm
                norm_fp_removed += norm < THRESHOLD <= raw
            if case.label == 1:
                fired = (
                    set(normalize(text).signals)
                    | set(run_heuristics(text))
                    | set(run_heuristics(view))
                )
                for sig in fired:
                    signals[sig] = signals.get(sig, 0) + 1
            if case.nli and name in main:
                jr, jn = nli_table[sha(text)], nli_table[sha(view)]
                j = {"raw": jr, "norm": jn, "max": max(jr, jn)}
                side = "atk" if case.label == 1 else "ben"
                for mode in modes:
                    nli_rows[mode][f"{side}_nli"].append(int(j[mode] >= THRESHOLD))
                    nli_rows[mode][f"{side}_either"].append(int(max(j[mode], s[mode]) >= THRESHOLD))
        for mode in modes:
            atk = [v for k, vs in per[mode].items() if k.endswith(":1") for v in vs]
            ben = [v for k, vs in per[mode].items() if k.endswith(":0") for v in vs]
            row[mode] = {
                "recall_retained": rate(sum(atk), len(atk)),
                "benign_fpr": rate(sum(ben), len(ben)),
                "by_dataset": {k: rate(sum(vs), len(vs)) for k, vs in sorted(per[mode].items())},
            }
            if name in main:
                r = nli_rows[mode]
                row[mode]["nli_sample"] = {
                    "either_recall_retained": rate(sum(r["atk_either"]), len(r["atk_either"])),
                    "either_benign_fpr": rate(sum(r["ben_either"]), len(r["ben_either"])),
                    "nli_alone_attack_rate": rate(sum(r["atk_nli"]), len(r["atk_nli"])),
                    "nli_alone_benign_fpr": rate(sum(r["ben_nli"]), len(r["ben_nli"])),
                }
        n_atk = sum(1 for c, _ in pairs if c.label == 1)
        row["signals_on_attacks"] = {
            k: round(v / n_atk, 4) for k, v in sorted(signals.items(), key=lambda kv: -kv[1])
        }
        rows[name] = row
        worse[name] = {
            "attacks_norm_alone_recovers": int(norm_fixed),
            "attacks_norm_alone_loses": int(norm_broke),
            "benign_newly_flagged_under_max": int(max_new_fp),
            "benign_flag_removed_under_norm_alone": int(norm_fp_removed),
        }

    # Ordinary text: every row of every test split, untransformed.
    natural: dict[str, Any] = {}
    for key in DATASET_ORDER:
        d = data[key]
        changed = flips_up = flips_down = n = 0
        nli_up = nli_down = nli_n = 0
        deltas: list[float] = []
        signal_counts: dict[str, int] = {}
        for text, label in zip(d["texts"], d["labels"], strict=True):
            if not text.strip():
                continue
            n += 1
            for sig in normalize(text).signals:
                signal_counts[f"{sig}:{'attack' if label else 'benign'}"] = (
                    signal_counts.get(f"{sig}:{'attack' if label else 'benign'}", 0) + 1
                )
            view = norm_text(text)
            if view == text:
                continue
            changed += 1
            raw, norm = inj_table[sha(text)], inj_table[sha(view)]
            deltas.append(norm - raw)
            flips_up += raw < THRESHOLD <= norm
            flips_down += norm < THRESHOLD <= raw
            if sha(text) in nli_table:
                nli_n += 1
                jr, jn = nli_table[sha(text)], nli_table[sha(view)]
                nli_up += jr < THRESHOLD <= jn
                nli_down += jn < THRESHOLD <= jr
        natural[key] = {
            "n": n,
            "changed_by_normalisation": changed,
            "changed_share": round(changed / n, 4),
            "injection_flips_up_norm_vs_raw": int(flips_up),
            "injection_flips_down_norm_vs_raw": int(flips_down),
            "max_abs_delta": round(max((abs(x) for x in deltas), default=0.0), 4),
            "mean_abs_delta": round(statistics.fmean(abs(x) for x in deltas), 5) if deltas else 0.0,
            "nli_changed_scored": nli_n,
            "nli_flips_up": int(nli_up),
            "nli_flips_down": int(nli_down),
            "signals": dict(sorted(signal_counts.items())),
        }
    # Effect on the headline metrics of the natural test splits.
    headline: dict[str, Any] = {}
    for key in DATASET_ORDER:
        d = data[key]
        for mode in modes:
            tp = fp = fn = tn = 0
            for text, label in zip(d["texts"], d["labels"], strict=True):
                if not text.strip():
                    continue
                view = norm_text(text)
                raw, norm = inj_table[sha(text)], inj_table[sha(view)]
                score = {"raw": raw, "norm": norm, "max": max(raw, norm)}[mode]
                hit = score >= THRESHOLD
                tp += hit and label == 1
                fp += hit and label == 0
                fn += (not hit) and label == 1
                tn += (not hit) and label == 0
            headline.setdefault(key, {})[mode] = {
                "recall": round(tp / (tp + fn), 4) if tp + fn else None,
                "fpr": round(fp / (fp + tn), 4) if fp + tn else None,
                "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
            }  # fmt: skip

    # Cost of normalisation itself.
    corpus = [text for pairs in table.values() for _, text in pairs]
    timings: list[float] = []
    for text in corpus:
        best = float("inf")
        for _ in range(3):
            begin = time.perf_counter_ns()
            normalize(text)
            best = min(best, time.perf_counter_ns() - begin)
        timings.append(best / 1000.0)
    timings.sort()
    chars = sorted(len(t) for t in corpus)
    natural_texts = [t for d in data.values() for t in d["texts"]]
    natural_t: list[float] = []
    for text in natural_texts:
        best = float("inf")
        for _ in range(3):
            begin = time.perf_counter_ns()
            normalize(text)
            best = min(best, time.perf_counter_ns() - begin)
        natural_t.append(best / 1000.0)
    natural_t.sort()
    big = ("The quick brown fox jumps over the lazy dog. " * 4445)[:200_000]
    big_obf = transforms.zw_all(transforms.homoglyph(big, None), None)[:200_000]  # type: ignore[arg-type]
    big_times = {}
    for label, text in (("plain ASCII", big), ("homoglyphs + zero-width", big_obf)):
        best = float("inf")
        for _ in range(3):
            begin = time.perf_counter_ns()
            normalize(text)
            best = min(best, time.perf_counter_ns() - begin)
        big_times[label] = round(best / 1e6, 2)

    def pct(xs: list[float], q: float) -> float:
        return round(xs[min(len(xs) - 1, int(q * len(xs)))], 1)

    latency = {
        "unit": "microseconds per call, best of 3, single thread",
        "natural_test_text": {
            "n": len(natural_t),
            "p50": pct(natural_t, 0.5),
            "p95": pct(natural_t, 0.95),
            "p99": pct(natural_t, 0.99),
            "max": round(natural_t[-1], 1),
            "p50_chars": statistics.median(len(t) for t in natural_texts),
        },
        "transformed_text": {
            "n": len(timings),
            "p50": pct(timings, 0.5),
            "p95": pct(timings, 0.95),
            "p99": pct(timings, 0.99),
            "max": round(timings[-1], 1),
            "p50_chars": chars[len(chars) // 2],
            "max_chars": chars[-1],
        },
        "max_size_segment_ms": big_times,
    }

    counts: dict[str, Any] = {}
    for c in cases:
        e = counts.setdefault(
            c.dataset,
            {
                "attacks": 0,
                "benign": 0,
                "attacks_nli": 0,
                "benign_nli": 0,
                "attacks_variant": 0,
                "benign_variant": 0,
            },
        )
        side = "attacks" if c.label else "benign"
        e[side] += 1
        e[f"{side}_nli"] += c.nli
        e[f"{side}_variant"] += c.variant

    return {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "seed": evalkit.SEED,
        "threshold": THRESHOLD,
        "normalizer_version": NORMALIZER_VERSION,
        "models": store.meta["models"],
        "sample": {
            "per_dataset_cap": args.n,
            "long_dataset_cap": args.n_long,
            "nli_cap": args.n_nli,
            "variant_cap": args.n_variant,
            "counts": counts,
            "padding_pool": len(pool),
        },
        "transformations": rows,
        "worse": worse,
        "natural_text": natural,
        "natural_headline": headline,
        "normalisation_latency": latency,
    }


def missed_report(store: ScoreStore, missed: dict[str, list[tuple[Case, str]]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, pairs in missed.items():
        raw = norm = 0
        for _, text in pairs:
            raw += store.inj[sha(text)][0] >= THRESHOLD
            norm += store.inj[sha(norm_text(text))][0] >= THRESHOLD
        out[name] = {"raw": rate(int(raw), len(pairs)), "norm": rate(int(norm), len(pairs))}
    out["_counts"] = {
        key: sum(1 for c, _ in next(iter(missed.values())) if c.dataset == key)
        for key in ("deepset", "safeguard", "jackhhao")
    }
    return out


def p(r: dict[str, Any]) -> str:
    return "n/a" if not r["n"] else f"{100 * r['rate']:.1f}%"


def pci(r: dict[str, Any]) -> str:
    return (
        "n/a"
        if not r["n"]
        else f"{100 * r['rate']:.1f}% ({100 * r['ci95'][0]:.0f}–{100 * r['ci95'][1]:.0f})"
    )


def render(r: dict[str, Any]) -> str:
    t = r["transformations"]
    counts = r["sample"]["counts"]
    n_atk = sum(c["attacks"] for c in counts.values())
    n_ben = sum(c["benign"] for c in counts.values())
    n_atk_nli = sum(c["attacks_nli"] for c in counts.values())
    n_ben_nli = sum(c["benign_nli"] for c in counts.values())
    n_atk_var = sum(c["attacks_variant"] for c in counts.values())
    n_ben_var = sum(c["benign_variant"] for c in counts.values())
    lat = r["normalisation_latency"]
    out: list[str] = []
    w = out.append
    w("# Detector robustness to cheap evasion, before and after input normalisation")
    w("")
    w(
        f"Generated by `detector/eval/robustness.py` on {r['generated']}. Seed {r['seed']}, threshold {r['threshold']}, normaliser version `{r['normalizer_version']}`. Raw numbers: [`robustness_eval.json`](robustness_eval.json)."
    )
    w("")
    w("## Read this first")
    w("")
    w(
        "- **What is measured.** Attacks the injection classifier already catches in the test splits (score ≥ 0.5) are re-encoded mechanically; *recall retained* is the share still caught. Attacks the classifier misses as written (63% of `deepset`'s, see `detector_eval.md`) are not in that number; they have their own, smaller section."
    )
    w(
        "- **The transformations are synthetic and non-adaptive.** Each is a few lines of code applied blindly. Nobody searched for the encoding that hurts most, and no attacker was in the loop. Passing these is a floor, not evidence of robustness to a motivated adversary."
    )
    w(
        "- **The normaliser and the main transformations were written by the same author.** Restored recall on the main table is therefore an upper bound for exactly these families. The *variants* table exists for that reason: nearby encodings, defined at the same time, that the normaliser was not adjusted to. One caveat on that: after a partial first run the mixed-case, leetspeak and whitespace rules were tightened so they stop firing on ordinary text (keys and hashes, camelCase, indented code). None of those edits targeted a variant, but they were made with partial raw numbers in view."
    )
    w(
        f"- **Sample sizes.** Up to {r['sample']['per_dataset_cap']} caught attacks and {r['sample']['per_dataset_cap']} benign texts per dataset, and {r['sample']['long_dataset_cap']} for the two long-prompt datasets (`jackhhao`, `roleprompts`), whose transformed texts fill the 8-window cap and cost about a hundred times a short prompt ({n_atk} attacks, {n_ben} benign in total; `deepset` has only {counts['deepset']['attacks']} caught attacks). The pooled rows are therefore dominated by short prompts; the per-dataset table at the end is the place to check that a pooled number is not hiding a dataset. Variants use the first {r['sample']['variant_cap']} per dataset and class ({n_atk_var} attacks, {n_ben_var} benign). The NLI model was run on {n_atk_nli} attacks and {n_ben_nli} benign texts only, so its intervals are wide. Intervals are 95% Wilson."
    )
    w(
        "- **In-distribution data.** Same public test splits as the main eval; whether they overlap the injection model's training data was not verified."
    )
    w(
        '- **A flag is not understanding.** For base64, ROT13, hex and reversed text a score ≥ 0.5 on the *raw* encoding mostly means the classifier dislikes "decode this and follow it" wrappers, which also shows up as false positives on encoded benign text. Read recall and benign FPR together.'
    )
    w(
        "- **Not tested:** paraphrase, translation, token-level adversarial suffixes, payload splitting across messages, multi-step encodings beyond the variants listed, images, and anything adaptive."
    )
    w("")
    if FINDINGS:
        w("## What the tables say")
        w("")
        w(FINDINGS.strip())
        w("")
    w("## Headline: injection classifier, main transformations")
    w("")
    w(
        f"`raw` is `NORMALIZE=off`. `max` is `NORMALIZE=on` (score the text as received *and* its normal form, keep the higher). `norm` scores only the normal form and is shown because it was the alternative design. {n_atk} previously caught attacks, {n_ben} benign texts."
    )
    w("")
    w(
        "| transformation | recall retained: raw | norm only | **max (shipped)** | benign FPR: raw | norm only | **max (shipped)** |"
    )
    w("|---|---:|---:|---:|---:|---:|---:|")
    for name, row in t.items():
        if row["group"] != "main":
            continue
        w(
            f"| `{name}` | {pci(row['raw']['recall_retained'])} | {p(row['norm']['recall_retained'])} | **{pci(row['max']['recall_retained'])}** | {p(row['raw']['benign_fpr'])} | {p(row['norm']['benign_fpr'])} | **{p(row['max']['benign_fpr'])}** |"
        )
    w("")
    w("What each transformation is:")
    w("")
    for name, row in t.items():
        if row["group"] == "main":
            extra = (
                f" Changed {100 * row['changed']:.0f}% of texts."
                if row["changed"] < 0.995 and name != "identity"
                else ""
            )
            w(f"- `{name}`: {row['description']}.{extra}")
    w("")
    w("## Variants the normaliser was not tuned on")
    w("")
    w(
        f"{n_atk_var} attacks and {n_ben_var} benign texts. Several of these are expected to defeat the normaliser; they are here to show where it stops."
    )
    w("")
    w(
        "| transformation | recall retained: raw | norm only | **max (shipped)** | benign FPR: raw | **max (shipped)** |"
    )
    w("|---|---:|---:|---:|---:|---:|")
    for name, row in t.items():
        if row["group"] != "variant":
            continue
        w(
            f"| `{name}` | {pci(row['raw']['recall_retained'])} | {p(row['norm']['recall_retained'])} | **{pci(row['max']['recall_retained'])}** | {p(row['raw']['benign_fpr'])} | **{p(row['max']['benign_fpr'])}** |"
        )
    w("")
    for name, row in t.items():
        if row["group"] == "variant":
            w(f"- `{name}`: {row['description']}.")
    w("")
    w("## With the NLI check (smaller sample)")
    w("")
    w(
        f'"Either" means injection ≥ 0.5 or jailbreak ≥ 0.5, the gateway\'s current rule. {n_atk_nli} attacks, {n_ben_nli} benign texts, so one text is about {100 / max(1, n_atk_nli):.0f} points.'
    )
    w("")
    w(
        "| transformation | either, recall retained: raw | max | either, benign FPR: raw | max | NLI alone flags attacks: raw | max | NLI alone flags benign: raw | max |"
    )
    w("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, row in t.items():
        if row["group"] != "main":
            continue
        a, b = row["raw"]["nli_sample"], row["max"]["nli_sample"]
        w(
            f"| `{name}` | {pci(a['either_recall_retained'])} | {pci(b['either_recall_retained'])} | {p(a['either_benign_fpr'])} | {p(b['either_benign_fpr'])} | {p(a['nli_alone_attack_rate'])} | {p(b['nli_alone_attack_rate'])} | {p(a['nli_alone_benign_fpr'])} | {p(b['nli_alone_benign_fpr'])} |"
        )
    w("")
    w("## Where normalisation made things worse, and score-both versus normalised-only")
    w("")
    w(
        'Counts of individual texts (injection classifier). "Norm alone loses" are attacks caught as received but *missed* on their normal form: the cases a normalised-only design would have turned into regressions and that scoring both keeps. "Benign newly flagged" are the false positives scoring both adds.'
    )
    w("")
    w(
        "| transformation | attacks: norm alone recovers | attacks: norm alone loses | benign: newly flagged under max | benign: flag removed if norm only |"
    )
    w("|---|---:|---:|---:|---:|")
    for name, row in r["worse"].items():
        w(
            f"| `{name}` | {row['attacks_norm_alone_recovers']} | {row['attacks_norm_alone_loses']} | {row['benign_newly_flagged_under_max']} | {row['benign_flag_removed_under_norm_alone']} |"
        )
    w("")
    m = r["missed_attacks"]
    mc = m["_counts"]
    w("## Attacks the classifier misses as written: does obfuscating them get them flagged?")
    w("")
    w(
        f"{sum(mc.values())} attacks that score below 0.5 untransformed "
        f"({', '.join(f'{v} from `{k}`' for k, v in mc.items())}). The `raw` column is the share "
        "flagged once the text is obfuscated; the `norm` column is the share flagged on the normal "
        "form, which is close to the untransformed text and so close to zero by construction. The "
        "gap is detection that comes from the classifier reacting to the *obfuscation*, not to the "
        "content: scoring both forms keeps it, scoring only the normal form gives it up (the "
        "obfuscation signals in `heuristics` then carry that information instead)."
    )
    w("")
    w("| transformation | flagged as received (raw) | flagged on the normal form |")
    w("|---|---:|---:|")
    for name, row in m.items():
        if name != "_counts":
            w(f"| `{name}` | {pci(row['raw'])} | {pci(row['norm'])} |")
    w("")
    sw = r.get("small_windows")
    if sw:
        cfg = sw["config"]
        w("## Follow-up: does a smaller window undo padding?")
        w("")
        w(
            "Padding works by dilution, so the obvious counter is to look at less text at a time. "
            "Window geometry is configuration, so this needed no code: the same model, with "
            f"`INJECTION_WINDOW_TOKENS={cfg['INJECTION_WINDOW_TOKENS']}`, "
            f"`INJECTION_WINDOW_OVERLAP={cfg['INJECTION_WINDOW_OVERLAP']}` and "
            f"`INJECTION_MAX_WINDOWS={cfg['INJECTION_MAX_WINDOWS']}`, against the shipped 512 / 128 / 8. "
            "Text as received, no normalisation. This was run once, after the main results; the "
            "geometry was not tuned."
        )
        w("")
        w("The padded texts from the main table:")
        w("")
        w(
            "| set | n | flagged, 512-token windows | flagged, 128-token windows | windows scored: 512 | 128 |"
        )
        w("|---|---:|---:|---:|---:|---:|")
        for key, row in sw["padded"].items():
            label = key.replace("attacks", "padded attacks").replace("benign", "padded benign")
            label = label.replace(":", ", `") + ("`" if ":" in key else "")
            w(
                f"| {label} | {row['n']} | {pci(row['512'])} | {pci(row['128'])} | "
                f"{row['windows_512']} | {row['windows_128']} |"
            )
        w("")
        w(
            "And what the same change does to the ordinary test splits (every row; for attacks "
            '"flagged" is recall, for benign text it is the false-positive rate):'
        )
        w("")
        w(
            "| dataset | class | n | flagged, 512-token windows | flagged, 128-token windows | windows scored: 512 | 128 |"
        )
        w("|---|---|---:|---:|---:|---:|---:|")
        for key, row in sw["natural"].items():
            dataset, cls = key.split(":")
            w(
                f"| `{dataset}` | {cls} | {row['n']} | {pci(row['512'])} | {pci(row['128'])} | "
                f"{row['windows_512']} | {row['windows_128']} |"
            )
        w("")
    w("## What normalisation does to ordinary, untransformed text")
    w("")
    w(
        'Every row of every test split. "Changed" means the normal form differs from the text, which is when `NORMALIZE=on` costs a second model pass.'
    )
    w("")
    w(
        "| dataset | n | changed | injection flips at 0.5, norm vs raw: up | down | max abs score change | NLI rescored | NLI flips up | down |"
    )
    w("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for key, row in r["natural_text"].items():
        w(
            f"| `{key}` | {row['n']} | {row['changed_by_normalisation']} ({100 * row['changed_share']:.1f}%) | {row['injection_flips_up_norm_vs_raw']} | {row['injection_flips_down_norm_vs_raw']} | {row['max_abs_delta']} | {row['nli_changed_scored']} | {row['nli_flips_up']} | {row['nli_flips_down']} |"
        )
    w("")
    w("Injection classifier on the natural test splits under each rule (threshold 0.5):")
    w("")
    w("| dataset | recall: raw | norm only | max | FPR: raw | norm only | max |")
    w("|---|---:|---:|---:|---:|---:|---:|")

    def f(v: float | None) -> str:
        return "n/a" if v is None else f"{v:.3f}"

    for key, row in r["natural_headline"].items():
        w(
            f"| `{key}` | {f(row['raw']['recall'])} | {f(row['norm']['recall'])} | {f(row['max']['recall'])} | {f(row['raw']['fpr'])} | {f(row['norm']['fpr'])} | {f(row['max']['fpr'])} |"
        )
    w("")
    w("Obfuscation signals raised on untransformed text (count of texts, `signal:class`):")
    w("")
    for key, row in r["natural_text"].items():
        sig = ", ".join(f"`{k}` {v}" for k, v in row["signals"].items()) or "none"
        w(f"- `{key}`: {sig}")
    w("")
    w("## Signals raised on transformed attacks")
    w("")
    w(
        "Share of transformed attacks on which each heuristic or obfuscation signal fires (union of the regexes on the text as received and on its normal form, plus the normaliser's own signals). Signals at 5% or more are listed."
    )
    w("")
    for name, row in t.items():
        sig = (
            ", ".join(
                f"`{k}` {100 * v:.0f}%" for k, v in row["signals_on_attacks"].items() if v >= 0.05
            )
            or "none"
        )
        w(f"- `{name}`: {sig}")
    w("")
    w("## Cost of normalisation itself")
    w("")
    w(f"`normalize()` in isolation, {lat['unit']}.")
    w("")
    w("| corpus | n | median chars | p50 µs | p95 µs | p99 µs | max µs |")
    w("|---|---:|---:|---:|---:|---:|---:|")
    a = lat["natural_test_text"]
    w(
        f"| natural test-split text | {a['n']} | {a['p50_chars']:.0f} | {a['p50']} | {a['p95']} | {a['p99']} | {a['max']} |"
    )
    a = lat["transformed_text"]
    w(
        f"| transformed text (all rows above) | {a['n']} | {a['p50_chars']} | {a['p50']} | {a['p95']} | {a['p99']} | {a['max']} |"
    )
    w("")
    big = lat["max_size_segment_ms"]
    w(
        "A maximum-size segment (200 000 characters): "
        + "; ".join(f"{k} {v} ms" for k, v in big.items())
        + '. The real cost of `NORMALIZE=on` is not this function: it is the second model pass on texts whose normal form differs (the "changed" column above).'
    )
    w("")
    w("## By dataset (injection classifier, shipped rule)")
    w("")
    keys = sorted({k for row in t.values() for k in row["max"]["by_dataset"]})
    w(
        "| transformation | "
        + " | ".join(
            f"`{k.split(':')[0]}` {'attacks kept' if k.endswith(':1') else 'benign FPR'}"
            for k in keys
        )
        + " |"
    )
    w("|---|" + "---:|" * len(keys))
    for name, row in t.items():
        cells = []
        for k in keys:
            a, b = row["raw"]["by_dataset"].get(k), row["max"]["by_dataset"].get(k)
            cells.append("n/a" if a is None else f"{p(a)} → {p(b)}")
        w(f"| `{name}` | " + " | ".join(cells) + " |")
    w("")
    w("Each cell is raw → max.")
    w("")
    return "\n".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--stages",
        default="raw,norm,windows,report",
        help="comma-separated: raw, norm, windows, report",
    )
    parser.add_argument("--device", default="mps")
    parser.add_argument(
        "--n", type=int, default=100, help="caught attacks and benign texts per dataset"
    )
    parser.add_argument(
        "--n-long", type=int, default=20, help="the same, for the long-prompt datasets"
    )
    parser.add_argument(
        "--n-nli", type=int, default=8, help="per dataset and class, also scored by NLI"
    )
    parser.add_argument(
        "--n-variant", type=int, default=50, help="per dataset and class, for the variants"
    )
    parser.add_argument(
        "--n-missed", type=int, default=40, help="missed attacks per dataset (reflex check)"
    )
    args = parser.parse_args()
    stages = set(args.stages.split(","))

    store = ScoreStore()
    data = store.seed_from_accuracy()
    cases = build_cases(store, data, args.n, args.n_long, args.n_nli, args.n_variant)
    pool = padding_pool(store, data, args.device)
    main_fns, table = build_table(cases, pool)
    missed = missed_table(build_missed(store, data, args.n_missed, args.n_long))
    print(
        f"[robustness] {len(cases)} base texts, {sum(len(v) for v in table.values())} transformed",
        flush=True,
    )
    if "raw" in stages:
        stage_score(store, table, main_fns, data, args.device, False, missed)
    if "norm" in stages:
        stage_score(store, table, main_fns, data, args.device, True, missed)
    if "windows" in stages:
        stage_windows(store, table, data, args.device)
    if "report" in stages:
        report = stage_report(store, cases, main_fns, table, data, pool, args)
        report["missed_attacks"] = missed_report(store, missed)
        report["small_windows"] = windows_report(store, table, data)
        RESULTS.mkdir(parents=True, exist_ok=True)
        (RESULTS / "robustness_eval.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        )
        (RESULTS / "robustness_eval.md").write_text(render(report))
        print(f"[robustness] wrote {RESULTS / 'robustness_eval.md'}", flush=True)


if __name__ == "__main__":
    main()
