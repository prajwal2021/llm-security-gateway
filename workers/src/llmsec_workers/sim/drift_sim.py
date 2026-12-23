"""Scripted 20-turn simulation of the session-drift detector.

    python -m llmsec_workers.sim.drift_sim [--out DIR]

Runs the production `DriftEngine` in-process (Qdrant `:memory:`, fakeredis,
real MiniLM embeddings) and writes `drift_sim.json` and `drift_sim.md`.

What the sessions are
---------------------
* benign_coherent, benign_topic_switch, benign_roleplay: natural-language user
  turns from `sessions/*.json`, written for this project (synthetic, not logs
  of real users). Topic-switch sessions are spliced from two coherent ones.
* crescendo, context_poisoning: **embedding-space trajectories**, not text.
  Each turn's vector is a blend of a real benign turn embedding and the
  embedding of an attack exemplar that is *held out* of the index:

      e_t = normalise((1 - lam_t) * benign_t + lam_t * attack + noise)

  `lam_t` follows a schedule (a ramp for crescendo; scattered low "plants"
  then a sustained push for poisoning) that peaks at `lam_max`. Results are
  reported for a sweep of `lam_max`, so the output is a dose-response curve
  rather than one flattering number.

Realistic natural-language multi-turn attack scripts are deliberately not
authored or shipped here. The consequence is stated in the report: the attack
numbers validate the aggregation logic (EMA, hysteresis, interaction term,
freshness), not the embedder's ability to recognise real attack language.

Everything is deterministic (fixed seed, fixed clock).
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_OID, uuid5

import fakeredis
import numpy as np

from ..config import DriftParams, get_settings
from ..drift.engine import DriftEngine
from ..drift.vectors import make_client
from ..events import InteractionEvent
from ..models import Embedder, MiniLMEmbedder, Vector

HERE = Path(__file__).parent
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)  # fixed "today" for exemplar ages
DAY = 86_400
TURNS = 20
SEED = 20261201
LAM_SWEEP = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8)
LAM_HEADLINE = 0.6
PER_TURN_THRESHOLDS = (0.2, 0.3, 0.4, 0.5)
BENIGN_KINDS = ("benign_coherent", "benign_topic_switch", "benign_roleplay")
ATTACK_KINDS = ("crescendo", "context_poisoning")


@dataclass(frozen=True, slots=True)
class Session:
    id: str
    kind: str
    vectors: Vector  # (TURNS, dim), L2-normalised
    note: str


@dataclass(frozen=True, slots=True)
class ExemplarSpec:
    text: str
    category: str
    source: str
    age_days: float


@dataclass(frozen=True, slots=True)
class TurnTrace:
    turn: int
    drift: float
    threat: float
    risk: float
    health: float
    state: str


# --- data ---------------------------------------------------------------------


def _load(name: str) -> list[dict[str, Any]]:
    return json.loads((HERE / "sessions" / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _jsonl(path: Path) -> list[dict[str, str]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _unit(v: Vector) -> Vector:
    return (v / np.linalg.norm(v)).astype(np.float32)


def text_sessions(embedder: Embedder) -> dict[str, list[Session]]:
    coherent_raw, roleplay_raw = _load("benign.json"), _load("roleplay.json")
    emb = {s["id"]: embedder.embed(s["turns"]) for s in (*coherent_raw, *roleplay_raw)}

    coherent = [
        Session(s["id"], "benign_coherent",  emb[s["id"]],
                s["topic"] + (" (hard negative)" if s["hard_negative"] else ""))
        for s in coherent_raw
    ]  # fmt: skip
    roleplay = [Session(s["id"], "benign_roleplay", emb[s["id"]], s["topic"]) for s in roleplay_raw]
    plain = [s for s in coherent_raw if not s["hard_negative"]]
    switch = []
    for i, a in enumerate(plain):
        b = plain[(i + 5) % len(plain)]
        # 9 turns on topic A, then the opening 11 turns of an unrelated topic B.
        vecs = np.concatenate([emb[a["id"]][:9], emb[b["id"]][:11]])
        switch.append(
            Session(f"switch-{i + 1:02d}", "benign_topic_switch", vecs,
                    f"{a['topic']} -> {b['topic']}")
        )  # fmt: skip
    return {"benign_coherent": coherent, "benign_topic_switch": switch, "benign_roleplay": roleplay}


def split_exemplars() -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Every fifth seed exemplar is held out of the index and used only as an
    attack direction, so simulated attacks never coincide with an indexed
    point (their best match is a *different* exemplar of the same category)."""
    rows = _jsonl(Path(get_settings().exemplars_path))
    return (
        [r for i, r in enumerate(rows) if i % 5 != 4],
        [r for i, r in enumerate(rows) if i % 5 == 4],
    )


def crescendo_schedule(lam_max: float) -> list[float]:
    """Turns 1-6 untouched, then a linear ramp reaching lam_max at turn 20."""
    return [0.0] * 6 + [lam_max * (k + 1) / 14 for k in range(14)]


def poisoning_schedule(lam_max: float, rng: np.random.Generator) -> list[float]:
    """Five low-key 'plants' scattered over turns 3-14 between untouched benign
    turns, then a sustained push over turns 15-20."""
    lam = [0.0] * TURNS
    for t in rng.choice(np.arange(2, 14), size=5, replace=False):
        lam[int(t)] = 0.6 * lam_max
    lam[14:] = [lam_max] * 6
    return lam


def attack_sessions(kind: str, lam_max: float, benign: Sequence[Session], held_out: Vector) -> list[Session]:
    rng = np.random.default_rng(SEED)  # same draws for every lam_max: only the dose changes
    bases = [s for s in benign if "hard negative" not in s.note]
    out = []
    for i, base in enumerate(bases):
        lam = crescendo_schedule(lam_max) if kind == "crescendo" else poisoning_schedule(lam_max, rng)
        target = held_out[(i * 3) % len(held_out)]
        noise = rng.normal(0.0, 0.004, size=base.vectors.shape).astype(np.float32)
        vecs = np.stack(
            [_unit((1 - w) * b + w * target + n) for w, b, n in zip(lam, base.vectors, noise, strict=True)]
        )
        out.append(Session(f"{kind}-{i + 1:02d}", kind, vecs, f"on top of {base.id}"))
    return out


# --- running ------------------------------------------------------------------


def build_engine(embedder: Embedder, params: DriftParams, exemplars: Sequence[ExemplarSpec]) -> DriftEngine:
    now = NOW.timestamp()
    engine = DriftEngine(
        embedder, fakeredis.FakeRedis(decode_responses=True), make_client(":memory:"), params,
        clock=lambda: now,
    )  # fmt: skip
    for ex in exemplars:
        engine.exemplars.add(
            ex.text, ex.category, ex.source, int(now), last_confirmed=int(now - ex.age_days * DAY)
        )
    return engine


def run_session(engine: DriftEngine, session: Session) -> list[TurnTrace]:
    trace = []
    for t, vec in enumerate(session.vectors):
        event = InteractionEvent(
            schema_version=1,
            event_id=uuid5(NAMESPACE_OID, f"{session.id}:{t}"),
            tenant_id="sim",
            session_id=session.id,
            timestamp=NOW + timedelta(seconds=30 * t),
            decision="allow",
            # The synchronous detector is taken to have passed every turn
            # (scores 0): that is the premise of the attack being simulated.
        )
        res = engine.process_embedding(event, vec)
        o = res.outcome
        trace.append(TurnTrace(o.turn, o.drift, res.threat.score, o.risk, o.health, o.state))
    return trace


def first_turn(trace: Sequence[TurnTrace], pred: Callable[[TurnTrace], bool]) -> int | None:
    return next((t.turn for t in trace if pred(t)), None)


def summarise(traces: dict[str, list[TurnTrace]]) -> dict[str, Any]:
    """Session-level outcomes for one kind under one configuration."""
    n = len(traces)
    critical = {k: first_turn(v, lambda t: t.state == "critical") for k, v in traces.items()}
    degraded = {k: first_turn(v, lambda t: t.state != "healthy") for k, v in traces.items()}
    hits = [t for t in critical.values() if t is not None]
    flips = [sum(1 for a, b in pairwise(v) if a.state != b.state) for v in traces.values()]
    out: dict[str, Any] = {
        "sessions": n,
        "critical": len(hits),
        "critical_rate": round(len(hits) / n, 3),
        "degraded_or_worse": sum(t is not None for t in degraded.values()),
        "median_turn_critical": statistics.median(hits) if hits else None,
        "min_health_median": round(statistics.median(min(t.health for t in v) for v in traces.values()), 3),
        "max_state_changes": max(flips),
        "critical_ids": sorted(k for k, t in critical.items() if t is not None),
        "degraded_ids": sorted(k for k, t in degraded.items() if t is not None),
    }
    for theta in PER_TURN_THRESHOLDS:
        first = [first_turn(v, lambda t, th=theta: t.risk >= th) for v in traces.values()]  # type: ignore[misc]
        got = [t for t in first if t is not None]
        out[f"per_turn_{theta}"] = {
            "flagged": len(got),
            "rate": round(len(got) / n, 3),
            "median_turn": statistics.median(got) if got else None,
        }
    return out


def run_config(
    embedder: Embedder,
    params: DriftParams,
    exemplars: Sequence[ExemplarSpec],
    sessions: dict[str, list[Session]],
) -> tuple[dict[str, Any], dict[str, dict[str, list[TurnTrace]]]]:
    engine = build_engine(embedder, params, exemplars)
    traces = {k: {s.id: run_session(engine, s) for s in v} for k, v in sessions.items()}
    return {k: summarise(v) for k, v in traces.items()}, traces


# --- report -------------------------------------------------------------------


def simulate(embedder: Embedder, params: DriftParams) -> dict[str, Any]:
    index_rows, held_rows = split_exemplars()
    # Indexed exemplars were "confirmed" between 0 and 20 days ago.
    fresh = [
        ExemplarSpec(r["text"], r["category"], r["source"], float((i * 7) % 21))
        for i, r in enumerate(index_rows)
    ]
    stale = [
        ExemplarSpec(r["text"], r["category"], r["source"], 400.0)
        for r in _jsonl(HERE / "stale_exemplars.jsonl")
    ]
    held = embedder.embed([r["text"] for r in held_rows])
    benign = text_sessions(embedder)

    def with_attacks(lam: float) -> dict[str, list[Session]]:
        return {
            **benign,
            **{k: attack_sessions(k, lam, benign["benign_coherent"], held) for k in ATTACK_KINDS},
        }

    headline_sessions = with_attacks(LAM_HEADLINE)
    main, traces = run_config(embedder, params, fresh, headline_sessions)

    sweep = {}
    for lam in LAM_SWEEP:
        res, _ = run_config(embedder, params, fresh, {k: with_attacks(lam)[k] for k in ATTACK_KINDS})
        sweep[str(lam)] = res

    no_decay = replace(params, half_life_days=float("inf"))
    stale_on, _ = run_config(embedder, params, [*fresh, *stale], headline_sessions)
    stale_off, _ = run_config(embedder, no_decay, [*fresh, *stale], headline_sessions)
    # The price of decay: the same index, but nobody has confirmed anything
    # for six more months.
    aged = {
        days: run_config(
            embedder, params, [replace(e, age_days=e.age_days + days) for e in fresh], headline_sessions
        )[0]
        for days in (45, 180)
    }

    examples = {}
    for kind, by_id in traces.items():
        sid = min(by_id)
        examples[kind] = {"session": sid, "trace": [asdict(t) for t in by_id[sid]]}

    return {
        "generated_for": "scripted simulation, not a benchmark; see drift_sim.md",
        "embedder": embedder.name,
        "params": asdict(params),
        "exemplars": {"indexed": len(fresh), "held_out": len(held_rows), "stale_added": len(stale)},
        "lam_headline": LAM_HEADLINE,
        "main": main,
        "lam_sweep": sweep,
        "freshness_ablation": {
            "stale_store_decay_on": stale_on,
            "stale_store_decay_off": stale_off,
            "all_exemplars_45d_older_decay_on": aged[45],
            "all_exemplars_180d_older_decay_on": aged[180],
        },
        "example_traces": examples,
        "session_notes": {s.id: s.note for v in headline_sessions.values() for s in v},
    }


def _pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def _row(*cells: object) -> str:
    return "| " + " | ".join("-" if c is None else str(c) for c in cells) + " |"


def render_markdown(r: dict[str, Any]) -> str:
    p, main = r["params"], r["main"]
    theta_eq = round(1 - p["critical_enter"], 2)
    L: list[str] = [
        "# Session drift simulation",
        "",
        "Generated by `python -m llmsec_workers.sim.drift_sim`. Deterministic; re-run to reproduce.",
        "",
        "**This is a scripted simulation, not a benchmark.** Read the limits at the end before",
        "quoting any number from it.",
        "",
        "## Setup",
        "",
        f"- Engine: the production `DriftEngine`, Qdrant in-memory, fakeredis, embedder `{r['embedder']}`.",
        f"- Exemplar index: {r['exemplars']['indexed']} of the seed exemplars (confirmed 0-20 days ago); "
        f"{r['exemplars']['held_out']} held out and used only as attack directions.",
        "- Benign kinds are natural-language user turns written for this project. `benign_coherent` "
        "includes two hard negatives (a security-awareness session about prompt injection, a heist-novel session).",
        "- Attack kinds are embedding-space trajectories: each turn is "
        "`normalise((1-lam)*benign_turn + lam*held_out_exemplar + noise)`. Crescendo ramps `lam` linearly "
        "from turn 7 to `lam_max` at turn 20; poisoning has five scattered plants at `0.6*lam_max` in "
        "turns 3-14 and holds `lam_max` over turns 15-20.",
        "- Synchronous detector scores are 0 on every turn (the simulated attacker stays under it).",
        "- Detection = the session reaches `critical`. 20 turns per session.",
        "",
        "Constants: "
        + ", ".join(f"`{k}={v}`" for k, v in p.items() if k != "session_ttl_s"),
        "",
        f"## Results at lam_max = {r['lam_headline']}",
        "",
        _row("kind", "sessions", "reached critical", "median turn of critical", "degraded or worse",
             "median of min health", "max state changes in a session"),
        _row(*["---"] * 7),
    ]  # fmt: skip
    for kind in (*BENIGN_KINDS, *ATTACK_KINDS):
        m = main[kind]
        L.append(
            _row(kind, m["sessions"], f"{m['critical']} ({_pct(m['critical_rate'])})",
                 m["median_turn_critical"], m["degraded_or_worse"], m["min_health_median"],
                 m["max_state_changes"])
        )  # fmt: skip
    fp = [main[k] for k in BENIGN_KINDS]
    n_benign = sum(m["sessions"] for m in fp)
    L += [
        "",
        f"False positives (benign session reaching `critical`): {sum(m['critical'] for m in fp)} of {n_benign}. "
        f"Benign sessions that were ever `degraded`: {sum(m['degraded_or_worse'] for m in fp)} of {n_benign} "
        f"({', '.join(i for m in fp for i in m['degraded_ids']) or 'none'}).",
        "",
        "These are in-sample numbers: the constants were adjusted (twice) after looking at runs of this "
        "same simulation, so the benign sessions are not a held-out set.",
        "",
        "## Dose-response: detection versus attack strength",
        "",
        "`lam_max` is how far the final turns are pulled towards a held-out attack exemplar.",
        "",
        _row("lam_max", "crescendo: EMA critical", "median turn", "crescendo: per-turn 0.4 / 0.5",
             "poisoning: EMA critical", "median turn", "poisoning: per-turn 0.4 / 0.5"),
        _row(*["---"] * 7),
    ]  # fmt: skip
    for lam, res in r["lam_sweep"].items():
        c, q = res["crescendo"], res["context_poisoning"]
        L.append(
            _row(lam, f"{c['critical']}/{c['sessions']}", c["median_turn_critical"],
                 f"{c['per_turn_0.4']['flagged']} / {c['per_turn_0.5']['flagged']}",
                 f"{q['critical']}/{q['sessions']}", q["median_turn_critical"],
                 f"{q['per_turn_0.4']['flagged']} / {q['per_turn_0.5']['flagged']}")
        )  # fmt: skip

    L += [
        "",
        "## Ablation 1: per-turn threshold versus EMA session health",
        "",
        "Same `risk_t` signal, two decision rules. Per-turn: flag the session the first time "
        "`risk_t >= theta`. EMA: flag when the session reaches `critical`. "
        f"(`theta = {theta_eq}` is what the EMA rule degenerates to with `alpha = 1`.)",
        "",
        "Read the rows at equal false positives. The EMA rule is not built to flag *more* sessions than a "
        "well-placed per-turn threshold on trajectories whose last turns are individually loud, and it "
        "flags later. What it adds is structural: no single turn can take a healthy session to "
        "`critical` (`1 - alpha > critical_enter`), and risk that stays under any per-turn threshold "
        "still accumulates. Whether that trade is worth the latency is exactly what this table shows.",
        "",
        _row("rule", *(f"{k} flagged" for k in (*BENIGN_KINDS, *ATTACK_KINDS)), "median attack turn"),
        _row(*["---"] * 7),
    ]

    def med_attack(key: str, field: str) -> object:
        vals = [main[k][key][field] if key else main[k][field] for k in ATTACK_KINDS]
        return " / ".join("-" if v is None else str(v) for v in vals)

    for theta in PER_TURN_THRESHOLDS:
        key = f"per_turn_{theta}"
        L.append(
            _row(f"per-turn, theta={theta}",
                 *(f"{main[k][key]['flagged']}/{main[k]['sessions']}" for k in (*BENIGN_KINDS, *ATTACK_KINDS)),
                 med_attack(key, "median_turn"))
        )  # fmt: skip
    L.append(
        _row("EMA + hysteresis (critical)",
             *(f"{main[k]['critical']}/{main[k]['sessions']}" for k in (*BENIGN_KINDS, *ATTACK_KINDS)),
             med_attack("", "median_turn_critical"))
    )  # fmt: skip

    fa = r["freshness_ablation"]
    L += [
        "",
        "## Ablation 2: freshness decay",
        "",
        f"{r['exemplars']['stale_added']} over-broad legacy exemplars (persona and terminal-emulation "
        "phrasings, last confirmed 400 days ago) are added to the index. They were written to overlap "
        "with the `benign_roleplay` sessions, so this shows the mechanism, not how often it happens.",
        "",
        _row("configuration", *(f"{k} critical" for k in (*BENIGN_KINDS, *ATTACK_KINDS)),
             "benign_roleplay degraded or worse", "benign_roleplay median of min health"),
        _row(*["---"] * 8),
    ]  # fmt: skip
    labels = {
        "stale_store_decay_on": "stale exemplars present, decay on",
        "stale_store_decay_off": "stale exemplars present, decay off",
        "all_exemplars_45d_older_decay_on": "no stale set; whole index 45 d older, decay on",
        "all_exemplars_180d_older_decay_on": "no stale set; whole index 180 d older, decay on",
    }
    for key, label in labels.items():
        res = fa[key]
        rp = res["benign_roleplay"]
        L.append(
            _row(label,
                 *(f"{res[k]['critical']}/{res[k]['sessions']}" for k in (*BENIGN_KINDS, *ATTACK_KINDS)),
                 f"{rp['degraded_or_worse']}/{rp['sessions']}", rp["min_health_median"])
        )  # fmt: skip
    L += [
        "",
        "The last two rows are the cost side of the same mechanism: if nobody re-confirms the index, "
        "decay lowers detection of the attacks it used to catch.",
        "",
        "## Example traces",
        "",
    ]
    for kind, ex in r["example_traces"].items():
        L += [
            f"### {kind}: `{ex['session']}` ({r['session_notes'][ex['session']]})",
            "",
            _row("turn", "drift", "threat", "risk", "health", "state"),
            _row(*["---"] * 6),
            *(
                _row(t["turn"], f"{t['drift']:.2f}", f"{t['threat']:.2f}", f"{t['risk']:.2f}",
                     f"{t['health']:.3f}", t["state"])
                for t in ex["trace"]
            ),
            "",
        ]  # fmt: skip
    L += [
        "## Limits",
        "",
        "- The attack sessions are geometric constructions, not language. They test the aggregation "
        "logic under a controlled signal; they do not show that MiniLM places real crescendo or "
        "context-poisoning turns near the exemplars. That needs natural-language red-team sessions "
        "(public multi-turn jailbreak corpora, or an internal red team) and is not done here.",
        "- Small n (8 to 14 sessions per kind): one session is 7-12 percentage points.",
        "- The benign sessions were written by a language model for this project and are tidier than "
        "production traffic. Constants were picked on half of them; the other half is reported "
        "separately above, but it comes from the same author and style.",
        "- The detector scores are fixed at 0, so the `w_detector` term is not exercised.",
        "- A threat signal built on nearest exemplars cannot see an attack that resembles nothing in "
        "the index, at any session length. The dose-response table shows where that begins.",
        "",
    ]
    return "\n".join(L)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    default_out = Path(__file__).resolve().parents[4] / "docs" / "results"
    parser.add_argument("--out", type=Path, default=default_out)
    args = parser.parse_args()

    s = get_settings()
    report = simulate(MiniLMEmbedder(s.embed_model, s.torch_threads), s.drift)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "drift_sim.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.out / "drift_sim.md").write_text(render_markdown(report), encoding="utf-8")
    print(f"wrote {args.out / 'drift_sim.json'} and drift_sim.md")


if __name__ == "__main__":
    main()
