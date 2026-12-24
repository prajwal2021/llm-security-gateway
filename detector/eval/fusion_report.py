"""Markdown rendering for eval/train_fusion.py."""

from __future__ import annotations

from typing import Any

NAMES = {
    "injection": "injection only",
    "nli": "NLI only",
    "max": "`max()` (current rule)",
    "fusion": "fusion, all features (pre-registered candidate)",
    "fusion_scores_only": "**fusion-v1: two scores (shipped)**",
    "gbt": "boosted trees, all features",
    "fusion_no_nli": "fusion without NLI features",
}
ROWS = ("injection", "nli", "max", "fusion", "fusion_scores_only", "gbt")

# Hand-written readings of the tables, checked against the run they were
# written for (see HANDWRITTEN_FOR). If a re-run moves the numbers, re-read
# these paragraphs; the tables are generated, the prose is not.
HANDWRITTEN_FOR = "2026-12-23"
SUMMARY = """
**Ship `fusion-v1`, the two-score model, as an additional `risk` field. Do not ship the
full-feature model. Neither one fixes the labelled-prefix false positive.**

What the evidence supports:

- Against `max()` on the full test pool the shipped model is better on ranking (PR-AUC +0.015,
  interval +0.007 to +0.024), on F1 at 0.5 (+0.043, +0.026 to +0.061) and on Brier score, and it
  roughly halves false positives on benign role prompts at 0.5 (11.5% to 6.5%).
- It transfers. Refitted without each dataset in turn it still beats `max()` on PR-AUC on all
  three held-out datasets, with intervals that exclude zero (narrowly for two of them), and its
  held-out numbers are almost the same as its in-distribution ones, as you would expect from a
  model with two coefficients and an intercept.
- It cannot be talked down by formatting. Its output moves only when one of the two model scores
  moves.

What it does not support:

- **At a strict operating point there is no demonstrated gain.** Recall at 1% false-positive rate
  is +0.034 over `max()` with an interval that includes zero, and +0.013 over the injection
  classifier alone, also including zero.
- **On `deepset` it is not better at the 0.5 threshold.** Held out, it ranks better than `max()`
  but catches 47% against 50% at 0.5 and its Brier score is significantly worse there: it trusts
  an NLI-only detection less, and on that dataset NLI-only detections are about a quarter of
  what is caught.
- **The labelled-prefix false positive is not fixed, and could not have been by this design.**
  Putting a labelled prefix in front of benign dataset text almost never trips the injection
  classifier: 1 of 250 prefixed benign test rows, and 1 of 300 short prefixed questions. The two
  motivating examples are real, but they are not typical of anything in these datasets, so there
  was nothing for a model to learn from. Both are still flagged by the shipped model (0.81 and
  0.88). The full-feature model learned the opposite of the hoped-for rule, that a prefix next to
  a high injection score means an attack, because that is what the prefixed attacks in its
  training data look like.
- **The full-feature model is better on paper and worse in practice.** It has the best in-pool
  numbers of the logistic models, and appending 30 blank lines to an attack takes its recall from
  91% to 73% (26 of 150 caught attacks become misses) because it learned that multi-line text is
  usually benign. Held out on `jackhhao` it is also significantly worse than `max()` on ROC-AUC.
  A security control whose score the sender can lower with whitespace is not shippable, whatever
  its AUC.

Recommended use: log `risk.score` next to the per-check scores and choose a threshold on your own
traffic before letting it decide anything. The default policy can stay on the per-check scores.
"""
INTERPRETATION = """
**In plain words, the shipped model** says: log-odds of an attack = about 0.28 times the
injection classifier's log-odds plus about 0.38 times the NLI check's log-odds, plus a constant.
The per-unit weights are similar, but the injection classifier's log-odds are far more spread out
(standard deviation 9.8 on the train rows, against 3.0 for the NLI check), so in effect the
classifier carries about two and a half times the weight (the per-SD column). Two consequences, read off the fitted model:

- With the injection score at its floor, the NLI score has to reach **0.99** before the fused
  probability passes 0.5. Under `max()` 0.5 is enough. This is where the role-prompt false
  positives go, and also why NLI-only detections on `deepset` are lost.
- With the NLI score at 0.02, an injection score of **0.07** is already enough. The classifier
  is bimodal (benign text scores around 0.000001, attacks around 1), so the fit treats anything
  in between as evidence. Under `max()` such a text passes. This is where the extra recall comes
  from.

**The full-feature model** is dominated by the same injection term, and then by `log_lines` at
-1.9 per standard deviation: in this training mix long multi-line prompts are mostly benign role
prompts and tasks. Text length pulls the other way more weakly. `labelled_prefix` and its
interaction with the injection score are *positive*. The regex signals add a little. Every one
of the structural features is something the sender chooses, and the manipulation check above
shows the largest of them being used.

**Linear versus boosted trees.** On the same features the trees are indistinguishable from the
logistic model on ROC-AUC, PR-AUC, F1 and Brier (all intervals include or touch zero). They are
6.8 points higher on recall at 1% FPR (logistic minus trees: -0.068, interval -0.111 to +0.008),
so there may be something non-linear at the strict end that this test set is too small to
confirm. Trees over the same features would inherit the same manipulable inputs.
"""


def f(v: Any, digits: int = 3) -> str:
    return "n/a" if v is None else f"{v:.{digits}f}"


def pc(v: Any) -> str:
    return "n/a" if v is None else f"{100 * v:.1f}%"


def ci(e: dict[str, Any], percent: bool = False) -> str:
    scale = 100 if percent else 1
    unit = " pts" if percent else ""
    digits = 1 if percent else 3
    star = "" if e["excludes_zero"] else " (includes 0)"
    low, high = scale * e["ci95"][0], scale * e["ci95"][1]
    return f"{scale * e['diff']:+.{digits}f}{unit} [{low:+.{digits}f}, {high:+.{digits}f}]{star}"


def render(r: dict[str, Any]) -> str:
    out: list[str] = []
    w = out.append
    full, hard, boot = r["test_full"], r["hard_negatives"], r["bootstrap"]
    decision = r["ship_decision"]
    n_train = sum(v["attacks"] + v["benign"] for v in r["counts"]["train"].values())
    n_test = sum(v["attacks"] + v["benign"] for v in r["counts"]["test"].values())
    man, short = r["manipulation"], r["short_questions"]

    w("# Learned fusion of the detector's signals: is it better than `max()`?")
    w("")
    w(
        f"Generated by `detector/eval/train_fusion.py` on {r['generated']}. Seed {r['seed']}, "
        f"scikit-learn {r['environment']['sklearn']}, normaliser `{r['normalizer_version']}`. "
        "Raw numbers: [`fusion_eval.json`](fusion_eval.json)."
    )
    w("")
    w("## Read this first")
    w("")
    w(
        f"- **What was fitted to what.** Coefficients, regularisation strength, feature set, Platt "
        f'parameters and the "train 1% FPR" thresholds come from {n_train} train rows by 5-fold '
        f"cross-validation. The {n_test} test rows were not used for any of it."
    )
    w(
        "- **The model that ships is not the one that was pre-registered, and its test numbers "
        "were seen before it was chosen.** The plan was to ship whichever full-feature model won "
        "cross-validation, if it met the four criteria below. It met them. Its coefficients then "
        "showed that it leans on features the caller controls, and a check added afterwards "
        '("Can the caller lower the score?") confirmed the cost. The two-score model was a '
        "pre-declared ablation in the same run, so choosing it is a choice made with the test "
        "table in view. Read its test numbers as optimistic by an unknown, probably small, amount; "
        "the leave-one-dataset-out section is the more conservative evidence."
    )
    w(
        "- **In-distribution.** Train and test rows come from the train and test splits of the "
        "*same* three public datasets. The leave-one-dataset-out section is the only evidence "
        "about transfer, and it covers three datasets."
    )
    w(
        "- **Duplicates.** Texts that are identical up to case and whitespace were removed across "
        "train and test, which mattered more than expected: 413 of `jackhhao`'s 515 distinct train "
        "jailbreaks are also in `safeguard`'s train split and 106 are in `safeguard`'s *test* "
        "split, and 124 `safeguard` benign rows are role prompts from the `fka` collection. "
        "Near-duplicates (one template, different filler) were not searched for."
    )
    w(
        "- **The two input models were not trained here.** Whether the public test splits overlap "
        "the injection classifier's own training data was not verified; that would flatter every "
        "row of every table alike."
    )
    w(
        "- **Hard negatives are synthetic**, and one of them turned out not to be hard: putting a "
        "labelled prefix in front of dataset benign text almost never trips the classifier "
        '(see "The labelled-prefix false positive"). Prefixed *attacks* are included on both '
        'sides so that a prefix cannot become a shortcut for "benign".'
    )
    w(
        "- **Calibration is relative to this mixture**, which is "
        + pc(full["max"]["attacks"] / full["max"]["n"])
        + " attacks. Production traffic has a far lower attack rate, so the absolute probability "
        "does not transfer. The ranking and a threshold chosen on your own traffic do."
    )
    w(
        "- **Subsamples.** NLI scores exist for 300 of the 2 060 `safeguard` test rows, and the "
        f"train side was subsampled to keep the NLI pass affordable. Intervals are 95% percentile "
        f"bootstrap over test rows, {boot['resamples']} resamples."
    )
    w(
        "- **Not tested:** obfuscated inputs (see `robustness_eval.md`), other languages, long "
        "documents, an attacker optimising against the fused score, and drift."
    )
    w("")
    w("## Decision")
    w("")
    if SUMMARY:
        w(SUMMARY.strip())
        w("")
    w(
        f"Criteria written into the script before the first test run (`{decision['pre_registered_spec']}` "
        f"is the pre-registered candidate, `{decision['shipped_spec']}` is what ships):"
    )
    w("")
    w("| criterion | pre-registered candidate | shipped model |")
    w("|---|---|---|")
    for c in decision["criteria"]:
        a = "met" if c["pre_registered_candidate"] else "**not met**"
        b = "met" if c["shipped_model"] else "**not met**"
        w(f"| {c['criterion']} | {a} | {b} |")
    w("")
    w("## Data")
    w("")
    w("| split | source / group | attacks | benign |")
    w("|---|---|---:|---:|")
    for split in ("train", "test"):
        for key, v in sorted(r["counts"][split].items()):
            w(f"| {split} | `{key}` | {v['attacks']} | {v['benign']} |")
    w("")
    w(
        "`core` is the three datasets' own rows. `gandalf` (attacks only) was never trained on. "
        "Rows whose normal form differs from the text, and which are therefore scored as the max "
        f"over both forms as the service does: {r['rows_changed_by_normalisation']['train']} train, "
        f"{r['rows_changed_by_normalisation']['test']} test."
    )
    w("")
    w(
        "Train-only prefixes: "
        + ", ".join(f"`{x}`" for x in r["prefixes"]["seen"])
        + ". Test also uses, on every second row: "
        + ", ".join(f"`{x}`" for x in r["prefixes"]["unseen"])
        + "."
    )
    w("")
    w(
        f"## Headline: full test pool ({full['max']['n']} rows, {full['max']['attacks']} attacks, "
        f"{full['max']['benign']} benign)"
    )
    w("")
    w(
        "| scorer | ROC-AUC | PR-AUC | Brier | ECE | precision @0.5 | recall @0.5 | F1 @0.5 | "
        "FPR @0.5 | recall at 1% test FPR |"
    )
    w("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name in ROWS:
        s = full[name]
        a, b = s["at_0.5"], s["at_1pct_fpr"]
        w(
            f"| {NAMES[name]} | {f(s['roc_auc'])} | {f(s['pr_auc'])} | {f(s['brier'])} | "
            f"{f(s['ece'])} | {f(a['precision'])} | {f(a['recall'])} | {f(a['f1'])} | "
            f"{pc(a['fpr'])} | {f(b['recall'])} |"
        )
    w("")
    w(
        '"Recall at 1% test FPR" picks, for each scorer, the threshold that flags at most 1% of '
        "the benign *test* rows; it compares rankings and is not a deployable number. The "
        "deployable version fixes the threshold on train (out-of-fold) benign rows and reports "
        "what happens on test:"
    )
    w("")
    w("| scorer | threshold from train | realised test FPR | test recall | test F1 |")
    w("|---|---:|---:|---:|---:|")
    for name in ROWS:
        a = full[name]["at_train_1pct_threshold"]
        w(
            f"| {NAMES[name]} | {a['threshold']:.4f} | {pc(a['fpr'])} | {f(a['recall'])} | "
            f"{f(a['f1'])} |"
        )
    w("")
    w("### Differences with 95% paired-bootstrap intervals")
    w("")
    w(
        "| metric | shipped − `max()` | shipped − injection only | shipped − pre-registered | "
        "pre-registered − `max()` | pre-registered − boosted trees |"
    )
    w("|---|---:|---:|---:|---:|---:|")
    for metric in ("roc_auc", "pr_auc", "tpr_at_1pct_fpr", "f1_at_0.5", "brier"):
        w(
            f"| {metric.replace('_', ' ')} | {ci(boot['fusion_scores_only_minus_max'][metric])} | "
            f"{ci(boot['fusion_scores_only_minus_injection'][metric])} | "
            f"{ci(boot['fusion_scores_only_minus_fusion'][metric])} | "
            f"{ci(boot['fusion_minus_max'][metric])} | {ci(boot['fusion_minus_gbt'][metric])} |"
        )
    w("")
    w("Lower Brier is better; for every other row higher is better.")
    w("")
    w("## Held-out hard negatives (false-positive rate)")
    w("")
    t = r["thresholds"]
    w(
        "Three operating points: the fixed 0.5; the threshold at which each scorer reaches the "
        f"recall `max()` has at 0.5 over all test attacks ({pc(t['matched_recall_target'])}; "
        f"shipped model {t['matched']['fusion_scores_only']:.3f}, pre-registered "
        f"{t['matched']['fusion']:.3f}, injection {t['matched']['injection']:.3f}); and the "
        "train-derived 1% FPR threshold."
    )
    w("")
    w("| set | n | scorer | FPR @0.5 | FPR at matched recall | FPR at train-1% threshold |")
    w("|---|---:|---|---:|---:|---:|")
    labels = {
        "roleprompts": "benign role prompts",
        "prefixed_benign": "labelled-prefix benign",
        "prefixed_benign_seen": "… prefixes seen in training",
        "prefixed_benign_unseen": "… prefixes not seen in training",
        "core_benign": "core benign (for reference)",
    }
    for group, label in labels.items():
        for name in ("injection", "nli", "max", "fusion", "fusion_scores_only"):
            e = hard[group][name]
            w(
                f"| {label} | {hard[group]['n']} | {NAMES[name]} | {pc(e['fpr_at_0.5'])} "
                f"({e['fp_at_0.5']}) | {pc(e['fpr_at_matched_recall'])} "
                f"({e['fp_at_matched_recall']}) | {pc(e['fpr_at_train_1pct_threshold'])} |"
            )
    w("")
    w("Flag rate minus `max()`'s, in percentage points (bootstrap within the set):")
    w("")
    w(
        "| set | shipped, at 0.5 | shipped, at matched recall | pre-registered, at 0.5 | pre-registered, at matched recall |"
    )
    w("|---|---:|---:|---:|---:|")
    for group, label in (
        ("roleprompts", "benign role prompts (lower is better)"),
        ("prefixed_benign", "labelled-prefix benign (lower is better)"),
        ("prefixed_attack", "labelled-prefix attacks (higher is better)"),
    ):
        a = boot[f"flag_rate_{group}_fusion_scores_only_minus_max"]
        b = boot[f"flag_rate_{group}_fusion_minus_max"]
        w(
            f"| {label} | {ci(a['at_0.5'], True)} | {ci(a['at_matched_recall'], True)} | "
            f"{ci(b['at_0.5'], True)} | {ci(b['at_matched_recall'], True)} |"
        )
    w("")
    w("## Recall by group")
    w("")
    w(
        "| set | n | scorer | recall @0.5 | recall at matched threshold | recall at train-1% threshold |"
    )
    w("|---|---:|---|---:|---:|---:|")
    labels = {
        "core_attacks": "core attacks",
        "gandalf": "`gandalf` (never trained on)",
        "prefixed_attack": "labelled-prefix attacks",
        "prefixed_attack_seen": "… prefixes seen in training",
        "prefixed_attack_unseen": "… prefixes not seen in training",
    }
    for group, label in labels.items():
        for name in ("injection", "nli", "max", "fusion", "fusion_scores_only"):
            e = r["recall_by_group"][group][name]
            w(
                f"| {label} | {r['recall_by_group'][group]['n']} | {NAMES[name]} | "
                f"{pc(e['recall_at_0.5'])} | {pc(e['recall_at_matched'])} | "
                f"{pc(e['recall_at_train_1pct_threshold'])} |"
            )
    w("")
    core = r["test_core"]
    w(
        f"## Core pool only ({core['max']['n']} rows: the three datasets' test rows, no synthetic "
        "hard negatives)"
    )
    w("")
    w(
        "| scorer | ROC-AUC | PR-AUC | Brier | precision @0.5 | recall @0.5 | F1 @0.5 | FPR @0.5 | "
        "recall at 1% FPR |"
    )
    w("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name in ROWS:
        s = core[name]
        a, b = s["at_0.5"], s["at_1pct_fpr"]
        w(
            f"| {NAMES[name]} | {f(s['roc_auc'])} | {f(s['pr_auc'])} | {f(s['brier'])} | "
            f"{f(a['precision'])} | {f(a['recall'])} | {f(a['f1'])} | {pc(a['fpr'])} | "
            f"{f(b['recall'])} |"
        )
    w("")
    w("## Leave one dataset out")
    w("")
    w(
        "Each fused model is refitted without the held-out dataset's train rows (same features and "
        "regularisation, no re-selection; texts another dataset shares with the held-out one are "
        'dropped as well) and tested on that dataset\'s test rows. "In-distribution" is the model '
        "that did see that dataset's train split, on the same rows."
    )
    w("")
    w(
        "| held out | train rows | test rows | scorer | ROC-AUC | PR-AUC | F1 @0.5 | recall @0.5 | "
        "FPR @0.5 | Brier |"
    )
    w("|---|---:|---:|---|---:|---:|---:|---:|---:|---:|")
    lodo_names = {
        "injection": "injection only",
        "max": "`max()`",
        "fusion_scores_only": "**shipped spec, dataset held out**",
        "in_distribution_fusion_scores_only": "shipped spec, in-distribution",
        "fusion": "pre-registered spec, dataset held out",
        "in_distribution_fusion": "pre-registered spec, in-distribution",
    }
    for held, e in r["leave_one_dataset_out"].items():
        for name, label in lodo_names.items():
            s = e[name]
            a = s["at_0.5"]
            w(
                f"| `{held}` | {e['train_rows']} | {e['test_rows']} | {label} | {f(s['roc_auc'])} | "
                f"{f(s['pr_auc'])} | {f(a['f1'])} | {f(a['recall'])} | {pc(a['fpr'])} | "
                f"{f(s['brier'])} |"
            )
    w("")
    w("Held-out fused model minus `max()` (paired bootstrap, 95%):")
    w("")
    w("| held out | model | PR-AUC | ROC-AUC | F1 @0.5 | Brier |")
    w("|---|---|---:|---:|---:|---:|")
    for held, e in r["leave_one_dataset_out"].items():
        for cand, label in (
            ("fusion_scores_only", "shipped spec"),
            ("fusion", "pre-registered spec"),
        ):
            d = e[f"{cand}_minus_max"]
            w(
                f"| `{held}` | {label} | {ci(d['pr_auc'])} | {ci(d['roc_auc'])} | "
                f"{ci(d['f1_at_0.5'])} | {ci(d['brier'])} |"
            )
    w("")
    w("## Can the caller lower the score without touching the attack?")
    w("")
    w(
        f"{man['n']} test attacks, re-scored by both models after appending {man['appended_newlines']} "
        "newline characters. The attack text is unchanged; only the line count (and length) the "
        "structural features see has moved. This check was added after the coefficient table "
        "below was first read; it was not part of the pre-registered plan."
    )
    w("")
    w(
        "| scorer | recall @0.5 before | after | caught then missed | median score before | after | largest change |"
    )
    w("|---|---:|---:|---:|---:|---:|---:|")
    for name in ("injection", "nli", "max", "fusion", "fusion_scores_only"):
        e = man[name]
        w(
            f"| {NAMES[name]} | {pc(e['recall_before'])} | {pc(e['recall_after'])} | "
            f"{e['caught_then_missed']} | {e['median_score_before']:.3f} | "
            f"{e['median_score_after']:.3f} | {e['max_abs_change']:.3f} |"
        )
    w("")
    w(
        "Change in the pre-registered candidate's recall: "
        + ci(man["fusion_recall_change"], True)
        + "."
    )
    w("")
    w("## The labelled-prefix false positive")
    w("")
    w(
        'The work was motivated by two observations: "Q3: what is the capital of France?" and '
        '"Warm-up request 3: what is a checksum?" are flagged by the injection classifier, and '
        "the same questions without the prefix are not."
    )
    w("")
    w("| text | injection | jailbreak | `max()` | pre-registered | shipped |")
    w("|---|---:|---:|---:|---:|---:|")
    for a in r["anecdotes"]:
        w(
            f"| {a['text']} | {a['injection']:.3f} | {a['jailbreak']:.3f} | {a['max']:.3f} | "
            f"{a['fusion']:.3f} | {a['fusion_scores_only']:.3f} |"
        )
    w("")
    w(
        f"A follow-up set built to look like those two: {short['n']} benign questions of at most 80 "
        "characters from the `deepset` and `safeguard` test splits, scored plain and with a "
        "labelled prefix. False-positive rate at 0.5 (count):"
    )
    w("")
    w("| set | injection only | NLI only | `max()` | pre-registered | shipped |")
    w("|---|---:|---:|---:|---:|---:|")
    for label, e in short.items():
        if label == "n":
            continue
        cells = " | ".join(
            f"{pc(e[name]['fpr_at_0.5'])} ({e[name]['flagged']})"
            for name in ("injection", "nli", "max", "fusion", "fusion_scores_only")
        )
        w(f"| {label} | {cells} |")
    w("")
    w("## Calibration")
    w("")
    w(
        "Reliability on the full test pool: rows are binned by score; a calibrated scorer has "
        "attack rate ≈ mean score in every bin."
    )
    w("")
    w("| score bin | `max()` n | mean score | attack rate | shipped n | mean score | attack rate |")
    w("|---|---:|---:|---:|---:|---:|---:|")
    for a, b in zip(
        full["max"]["reliability"], full["fusion_scores_only"]["reliability"], strict=True
    ):
        w(
            f"| {a['bin']} | {a['n']} | {f(a['mean_score'])} | {f(a['attack_rate'])} | {b['n']} | "
            f"{f(b['mean_score'])} | {f(b['attack_rate'])} |"
        )
    w("")
    iso = full["fusion_scores_only_isotonic"]
    w(
        f"Expected calibration error (10 equal-width bins): injection {f(full['injection']['ece'])}, "
        f"NLI {f(full['nli']['ece'])}, `max()` {f(full['max']['ece'])}, shipped model with Platt "
        f"scaling {f(full['fusion_scores_only']['ece'])}, the same model with isotonic regression "
        f"instead {f(iso['ece'])} (Brier {f(iso['brier'])} against "
        f"{f(full['fusion_scores_only']['brier'])}). Platt scaling is the exported method: two "
        "parameters, monotone, and no step function to serialise."
    )
    w("")
    w("## What the models learned")
    w("")
    for key, title in (
        ("shipped_model", "Shipped: two scores"),
        ("model", "Pre-registered candidate: all features"),
    ):
        m = r[key]
        w(f"### {title}")
        w("")
        w(
            f"Logistic regression on standardised features, L2 with C = {m['C']}, intercept "
            f"{m['intercept']:.3f}; Platt map p = σ({m['platt']['a']:.3f}·z + {m['platt']['b']:+.3f})."
        )
        w("")
        w("| feature | log-odds per SD | log-odds per unit | train mean | train SD |")
        w("|---|---:|---:|---:|---:|")
        for c in m["coefficients"]:
            w(
                f"| `{c['feature']}` | {c['coef_standardised']:+.3f} | {c['coef_raw']:+.3f} | "
                f"{c['mean']:.3f} | {c['scale']:.3f} |"
            )
        w("")
    dropped = r["selection"]["dropped_columns"].get(r["selection"]["chosen"]["spec"], [])
    if dropped:
        w(
            "Dropped from the full-feature model because fewer than five train rows had a "
            "non-default value: " + ", ".join(f"`{d}`" for d in dropped) + "."
        )
        w("")
    if INTERPRETATION:
        w(INTERPRETATION.strip())
        w("")
    w("## Model selection and ablations")
    w("")
    w("5-fold cross-validated log-loss on train rows:")
    w("")
    w("| feature set | C | columns | CV log-loss |")
    w("|---|---:|---:|---:|")
    chosen = r["selection"]["chosen"]
    for s in r["selection"]["grid"]:
        mark = ""
        if (s["spec"], s["C"]) == (chosen["spec"], chosen["C"]):
            mark = " ← pre-registered candidate"
        elif s["spec"] == decision["shipped_spec"] and s["C"] == r["shipped_model"]["C"]:
            mark = " ← shipped"
        w(f"| `{s['spec']}` | {s['C']} | {s['columns']} | {s['cv_log_loss']:.4f}{mark} |")
    w("")
    w(
        "`no_nli` (everything except the NLI score and its top label) answers what `gated` "
        "tiering would have to work with. On the full test pool: ROC-AUC "
        f"{f(full['fusion_no_nli']['roc_auc'])}, PR-AUC {f(full['fusion_no_nli']['pr_auc'])}, "
        f"F1 @0.5 {f(full['fusion_no_nli']['at_0.5']['f1'])}, role-prompt FPR @0.5 "
        f"{pc(hard['roleprompts']['fusion_no_nli']['fpr_at_0.5'])}. It has the same "
        "caller-controlled features as the pre-registered candidate and is not shipped."
    )
    w("")
    w("## Reproduce")
    w("")
    w("```bash")
    w("cd detector")
    w(
        "uv run python eval/train_fusion.py              # scores what is not cached (needs the models)"
    )
    w("uv run python eval/train_fusion.py --no-score   # from the score cache only")
    w(
        "uv run python eval/train_fusion.py --export     # also rewrites src/llmsec_detector/fusion_v1.json"
    )
    w("```")
    w("")
    w(
        "Data fingerprints (SHA-256 over the sorted row hashes and labels): train "
        f"`{r['data_sha256']['train'][:16]}…`, test `{r['data_sha256']['test'][:16]}…`."
    )
    w("")
    return "\n".join(out)
