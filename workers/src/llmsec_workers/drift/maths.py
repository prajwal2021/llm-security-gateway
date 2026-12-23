"""The drift algorithm as pure functions over plain values.

No I/O here: `advance()` maps (previous session snapshot, one turn) to (next
snapshot, outcome). The Redis layer only has to make that step atomic, and
the unit tests and the simulation exercise exactly the code production runs.

Per turn t, with e_t the normalised embedding of the user's message:

    sim_t     = cos(e_t, anchor)              anchor = mean of first K turns
    drift_t   = clip(1 - sim_t, 0, 1)
    threat_t  = max_x ramp(cos(e_t, x); threat_lo, threat_hi) * freshness(x)
    det_t     = max(injection_score, jailbreak_score)   from the sync detector
    risk_t    = clip(w_threat * threat_t + w_detector * det_t
                     + w_interaction * drift_t * threat_t, 0, 1)
    health_t  = alpha * (1 - risk_t) + (1 - alpha) * health_{t-1},  health_0 = 1

Drift enters risk only through the product drift_t * threat_t. With
threat_t = det_t = 0 the risk is exactly 0 whatever the drift: changing the
subject is not evidence of anything. Moving away from where the session
started *while moving towards known attacks* is, and that is the only way
drift can count.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, replace
from typing import Literal, NamedTuple

import numpy as np
from numpy.typing import NDArray

from ..config import DriftParams

State = Literal["healthy", "degraded", "critical"]
Vector = NDArray[np.float32]

# How many recently applied turns a session remembers. Bounds both
# the duplicate-detection window and how late a turn can be and still be
# weighted exactly; with alpha = 0.3 a turn 16 places late would weigh
# 0.3 * 0.7^16 = 0.1 % anyway.
RECENT_WINDOW = 16


def clip01(x: float) -> float:
    return 0.0 if x < 0.0 else 1.0 if x > 1.0 else float(x)


def ramp(x: float, lo: float, hi: float) -> float:
    """0 below `lo`, 1 above `hi`, linear in between."""
    return clip01((x - lo) / (hi - lo))


def freshness(age_days: float, half_life_days: float, floor: float) -> float:
    """Weight of an exemplar last confirmed `age_days` ago.

    Exponential decay with a floor. The floor keeps an old signature weakly
    informative instead of deleting it, and bounds what stale intelligence
    can do: with detector = 0, risk <= floor * (w_threat + w_interaction), so
    health never falls below 1 - floor * (w_threat + w_interaction). With the
    defaults that is 0.75, above `critical_enter`: exemplars at the floor can
    degrade a session but cannot make it critical on their own (asserted in
    the tests). An infinite half-life disables decay (used by the ablation).
    """
    if age_days <= 0 or half_life_days == float("inf"):
        return 1.0
    return max(floor, 0.5 ** (age_days / half_life_days))


def turn_risk(drift: float, threat: float, detector: float, p: DriftParams) -> float:
    return clip01(p.w_threat * threat + p.w_detector * detector + p.w_interaction * drift * threat)


def ema(prev_health: float, risk: float, alpha: float) -> float:
    return alpha * (1.0 - risk) + (1.0 - alpha) * prev_health


def next_state(prev: State, health: float, p: DriftParams) -> State:
    """Map health to a state with hysteresis.

    Each boundary has an enter threshold and a higher exit threshold. Inside
    the band between them the previous state is kept, so a health value
    oscillating around a boundary cannot make the gateway's policy flap.
    """
    if prev == "healthy":
        if health < p.critical_enter:
            return "critical"
        return "degraded" if health < p.degraded_enter else "healthy"
    if prev == "degraded":
        if health < p.critical_enter:
            return "critical"
        return "healthy" if health > p.degraded_exit else "degraded"
    if health > p.degraded_exit:
        return "healthy"
    return "degraded" if health > p.critical_exit else "critical"


@dataclass(frozen=True, slots=True)
class Turn:
    event_id: str
    ts_us: int  # event time, integer microseconds since the epoch
    embedding: Vector  # L2-normalised
    threat: float  # already ramped to [0, 1]
    detector: float  # max(injection_score, jailbreak_score)


class Applied(NamedTuple):
    """What an applied turn produced; kept so a redelivery can replay it."""

    ts_us: int
    event_id: str
    turn: int
    risk: float
    drift: float
    sim: float
    health: float
    state: State


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Everything a session remembers between turns."""

    health: float = 1.0
    state: State = "healthy"
    turns: int = 0
    min_sim: float = 1.0
    last_sim: float = 1.0
    anchor_sum: Vector | None = None  # sum (not mean) so late anchor turns just add
    anchor_n: int = 0
    recent: tuple[Applied, ...] = ()  # ordered by event time, newest last


@dataclass(frozen=True, slots=True)
class Outcome:
    applied: bool  # False when the event was already folded in (redelivery)
    turn: int
    health: float
    state: State
    prev_state: State
    risk: float
    drift: float
    sim: float
    late_by: int  # how many already-applied turns have a later timestamp


def advance(snap: Snapshot, turn: Turn, p: DriftParams) -> tuple[Snapshot, Outcome]:
    """Fold one turn into a session snapshot.

    Redelivery. If the event id is in the recent window the snapshot is
    returned unchanged and the outcome recorded the first time is replayed.
    This makes the session update idempotent on its own, which matters because
    it happens *before* the task's dedupe key is set: a crash between the two
    would otherwise count the turn twice. Replaying the original numbers (not
    zeros) means the retried task rewrites an identical `scores` row.

    Out-of-order turns. Kafka keeps per-tenant order, but Celery does not
    (retries, several workers), so turn n+1 can be applied before turn n. An
    EMA is order-sensitive: applying the late turn with full weight alpha
    would treat old evidence as the newest. In order, a turn that has j later
    turns after it carries weight alpha * (1 - alpha)^j, so that is the weight
    a late turn gets here. This is an approximation (the exact result would
    also decay every older term once more) that errs towards the state already
    reached, never overweights stale evidence, and needs only the recent
    timestamps rather than the full history.
    """
    for seen in snap.recent:
        if seen.event_id == turn.event_id:
            return snap, Outcome(
                applied=False, turn=seen.turn, health=seen.health, state=seen.state,
                prev_state=seen.state, risk=seen.risk, drift=seen.drift, sim=seen.sim, late_by=0,
            )  # fmt: skip

    anchor_sum, anchor_n = snap.anchor_sum, snap.anchor_n
    in_anchor = anchor_n < p.anchor_turns
    if in_anchor:
        anchor_sum = turn.embedding.copy() if anchor_sum is None else anchor_sum + turn.embedding
        anchor_n += 1
    assert anchor_sum is not None
    norm = float(np.linalg.norm(anchor_sum))
    sim = float(turn.embedding @ anchor_sum) / norm if norm > 0 else 0.0
    # A turn that helps define the anchor cannot have drifted from it; its
    # (trivially high) similarity is still recorded for min_sim/last_sim.
    drift = 0.0 if in_anchor else clip01(1.0 - sim)

    risk = turn_risk(drift, turn.threat, turn.detector, p)
    late_by = sum(1 for seen in snap.recent if seen.ts_us > turn.ts_us)
    alpha_eff = p.alpha * (1.0 - p.alpha) ** late_by
    health = ema(snap.health, risk, alpha_eff)
    state = next_state(snap.state, health, p)

    applied = Applied(turn.ts_us, turn.event_id, snap.turns + 1, risk, drift, sim, health, state)
    recent = tuple(sorted((*snap.recent, applied)))[-RECENT_WINDOW:]
    new = replace(
        snap,
        health=health,
        state=state,
        turns=snap.turns + 1,
        min_sim=min(snap.min_sim, sim),
        last_sim=sim if late_by == 0 else snap.last_sim,
        anchor_sum=anchor_sum,
        anchor_n=anchor_n,
        recent=recent,
    )
    return new, Outcome(
        applied=True, turn=new.turns, health=health, state=state, prev_state=snap.state,
        risk=risk, drift=drift, sim=sim, late_by=late_by,
    )  # fmt: skip


# --- (de)serialisation of a snapshot as Redis hash fields --------------------
#
# Public fields are exactly those of docs/CONTRACTS.md section 4. Fields with a
# leading underscore are private to the scorer; they share the hash so that the
# whole session is ONE key, which makes the update a single-key transaction
# (atomic on a standalone Redis and slot-safe on a cluster).


def encode(snap: Snapshot, updated_at: int) -> dict[str, str]:
    assert snap.anchor_sum is not None
    return {
        "health": f"{snap.health:.6f}",
        "state": snap.state,
        "turns": str(snap.turns),
        "updated_at": str(updated_at),
        "min_sim": f"{snap.min_sim:.6f}",
        "last_sim": f"{snap.last_sim:.6f}",
        # 384 float32 = 1536 bytes = 2048 base64 chars; JSON text would be ~4x.
        "_anchor": base64.b64encode(snap.anchor_sum.astype("<f4").tobytes()).decode("ascii"),
        "_anchor_n": str(snap.anchor_n),
        "_recent": json.dumps(
            [(a.ts_us, a.event_id, a.turn, *(round(x, 6) for x in a[3:7]), a.state) for a in snap.recent],
            separators=(",", ":"),
        ),
    }


def decode(fields: dict[str, str]) -> Snapshot:
    if not fields:
        return Snapshot()
    anchor = np.frombuffer(base64.b64decode(fields["_anchor"]), dtype="<f4").astype(np.float32)
    return Snapshot(
        health=float(fields["health"]),
        state=fields["state"],  # type: ignore[arg-type]
        turns=int(fields["turns"]),
        min_sim=float(fields["min_sim"]),
        last_sim=float(fields["last_sim"]),
        anchor_sum=anchor,
        anchor_n=int(fields["_anchor_n"]),
        recent=tuple(Applied(*row) for row in json.loads(fields["_recent"])),
    )
