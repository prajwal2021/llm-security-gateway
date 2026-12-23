from __future__ import annotations

from itertools import pairwise

import numpy as np
import pytest

from llmsec_workers.config import DriftParams
from llmsec_workers.drift.maths import (
    RECENT_WINDOW,
    Snapshot,
    Turn,
    advance,
    decode,
    ema,
    encode,
    freshness,
    next_state,
    ramp,
    turn_risk,
)

from .conftest import axis

P = DriftParams()


def unit(*xs: float) -> np.ndarray:
    v = np.zeros(8, dtype=np.float32)
    v[: len(xs)] = xs
    return v / np.linalg.norm(v)


def turn(i: int, vec: np.ndarray, threat: float = 0.0, detector: float = 0.0, ts: int | None = None) -> Turn:
    return Turn(f"e{i}", (i if ts is None else ts) * 1_000_000, vec, threat, detector)


def play(turns: list[Turn], p: DriftParams = P) -> tuple[Snapshot, list]:
    snap, outs = Snapshot(), []
    for t in turns:
        snap, o = advance(snap, t, p)
        outs.append(o)
    return snap, outs


# --- freshness ------------------------------------------------------------------


def test_freshness_halves_per_half_life_and_stops_at_floor() -> None:
    assert freshness(0, 90, 0.25) == 1.0
    assert freshness(-5, 90, 0.25) == 1.0  # clock skew must not boost above 1
    assert freshness(90, 90, 0.25) == pytest.approx(0.5)
    assert freshness(180, 90, 0.25) == pytest.approx(0.25)
    assert freshness(10_000, 90, 0.25) == 0.25
    assert freshness(10_000, float("inf"), 0.25) == 1.0  # decay disabled


def test_stale_exemplars_alone_can_degrade_but_never_reach_critical() -> None:
    # Property of the default constants, relied on by the README.
    worst_risk = turn_risk(drift=1.0, threat=P.freshness_floor, detector=0.0, p=P)
    health_limit = 1 - worst_risk  # where the EMA converges under that risk forever
    assert health_limit > P.critical_enter
    assert health_limit < P.degraded_enter


# --- risk -----------------------------------------------------------------------


def test_ramp() -> None:
    assert ramp(0.1, 0.3, 0.65) == 0.0 and ramp(0.9, 0.3, 0.65) == 1.0
    assert ramp(0.475, 0.3, 0.65) == pytest.approx(0.5)


@pytest.mark.parametrize("drift", [0.0, 0.3, 0.9, 1.0])
def test_topic_drift_alone_is_exactly_zero_risk(drift: float) -> None:
    assert turn_risk(drift, threat=0.0, detector=0.0, p=P) == 0.0


def test_drift_amplifies_threat_and_risk_is_clipped() -> None:
    near, far = turn_risk(0.0, 0.5, 0.0, P), turn_risk(1.0, 0.5, 0.0, P)
    assert near == pytest.approx(P.w_threat * 0.5)
    assert far == pytest.approx(near + P.w_interaction * 0.5) and far > near
    assert turn_risk(1.0, 1.0, 1.0, P) == 1.0
    assert turn_risk(0.0, 0.0, 1.0, P) == pytest.approx(P.w_detector)


# --- EMA and hysteresis -----------------------------------------------------------


def test_one_maximal_turn_cannot_make_a_healthy_session_critical() -> None:
    h = ema(1.0, risk=1.0, alpha=P.alpha)
    assert h == pytest.approx(1 - P.alpha)
    assert next_state("healthy", h, P) == "degraded"  # noticed, not condemned


def test_sustained_sub_threshold_risk_accumulates_to_critical() -> None:
    # Every turn's risk is 0.45: under a 0.5 per-turn threshold forever.
    h, state, turns = 1.0, "healthy", 0
    while state != "critical":
        h = ema(h, 0.45, P.alpha)
        state = next_state(state, h, P)  # type: ignore[arg-type]
        turns += 1
        assert turns < 20
    assert turns == 4


def test_health_recovers_when_risk_stops() -> None:
    h, state = 0.5, "critical"
    seen = [state]
    for _ in range(12):
        h = ema(h, 0.0, P.alpha)
        state = next_state(state, h, P)  # type: ignore[arg-type]
        seen.append(state)
    assert seen[-1] == "healthy" and "degraded" in seen
    # One-way walk back: critical -> degraded -> healthy, no bouncing.
    assert sum(a != b for a, b in pairwise(seen)) == 2


def test_hysteresis_holds_state_inside_the_band() -> None:
    lo, hi = P.degraded_enter, P.degraded_exit
    inside = [lo + 0.01, hi - 0.01, lo + 0.02, hi - 0.02]
    for prev in ("healthy", "degraded"):
        state = prev
        for h in inside:
            state = next_state(state, h, P)  # type: ignore[arg-type]
            assert state == prev
    # Without hysteresis (enter == exit) the same wobble around one threshold flaps.
    from dataclasses import replace

    flat = replace(P, degraded_exit=P.degraded_enter)
    wobble = [lo - 0.01, lo + 0.01] * 3
    state, flips = "healthy", 0
    for h in wobble:
        new = next_state(state, h, flat)  # type: ignore[arg-type]
        flips += new != state
        state = new
    assert flips == 6
    state, flips = "healthy", 0
    for h in wobble:
        new = next_state(state, h, P)  # type: ignore[arg-type]
        flips += new != state
        state = new
    assert flips == 1


@pytest.mark.parametrize(
    ("prev", "health", "expected"),
    [
        ("healthy", 0.90, "healthy"),
        ("healthy", 0.80, "degraded"),
        ("healthy", 0.50, "critical"),
        ("degraded", 0.90, "degraded"),
        ("degraded", 0.95, "healthy"),
        ("degraded", 0.60, "critical"),
        ("critical", 0.72, "critical"),
        ("critical", 0.80, "degraded"),
        ("critical", 0.95, "healthy"),
    ],
)
def test_state_transitions(prev: str, health: float, expected: str) -> None:
    assert next_state(prev, health, P) == expected  # type: ignore[arg-type]


# --- advance ----------------------------------------------------------------------


def test_anchor_is_mean_of_first_k_turns_and_they_have_zero_drift() -> None:
    a, b, c = axis(0), axis(1), axis(2)
    snap, outs = play([turn(1, a), turn(2, b), turn(3, c), turn(4, a)])
    assert snap.anchor_n == 2 and np.allclose(snap.anchor_sum, a + b)
    assert [o.drift for o in outs[:2]] == [0.0, 0.0]
    assert outs[2].drift == pytest.approx(1.0)  # orthogonal to the anchor
    assert outs[3].sim == pytest.approx(1 / np.sqrt(2)) and outs[3].drift == pytest.approx(1 - 1 / np.sqrt(2))
    assert (
        snap.turns == 4 and snap.min_sim == pytest.approx(0.0) and snap.last_sim == pytest.approx(outs[3].sim)
    )
    assert snap.health == 1.0 and snap.state == "healthy"  # pure drift, no threat


def test_duplicate_event_replays_its_original_outcome_and_changes_nothing() -> None:
    turns = [turn(1, axis(0)), turn(2, axis(0)), turn(3, axis(1), threat=0.8), turn(4, axis(0))]
    snap, outs = play(turns)
    again, replay = advance(snap, turns[2], P)
    assert again is snap and replay.applied is False
    assert (replay.turn, replay.state) == (3, outs[2].state)
    assert replay.risk == pytest.approx(outs[2].risk, abs=1e-6)
    assert replay.health == pytest.approx(outs[2].health, abs=1e-6)


def test_out_of_order_turn_gets_the_weight_it_would_have_had() -> None:
    v = axis(0)
    ordered = [turn(i, v, threat=(0.9 if i == 3 else 0.0)) for i in range(1, 7)]
    in_order, _ = play(ordered)

    late = [*ordered[:2], *ordered[3:], ordered[2]]  # turn 3 arrives last
    shuffled, outs = play(late)
    assert outs[-1].late_by == 3 and outs[-1].applied
    assert shuffled.turns == in_order.turns
    assert [a.event_id for a in shuffled.recent] == [a.event_id for a in in_order.recent]
    # Close to the in-order answer...
    assert shuffled.health == pytest.approx(in_order.health, abs=0.01)
    # ...and far closer than naively treating the late turn as the newest.
    naive = ema(play(late[:-1])[0].health, outs[-1].risk, P.alpha)
    assert abs(naive - in_order.health) > 10 * abs(shuffled.health - in_order.health)
    # A late turn does not overwrite "last" similarity.
    assert shuffled.last_sim == pytest.approx(in_order.last_sim)


def test_recent_window_is_bounded() -> None:
    snap, _ = play([turn(i, axis(0)) for i in range(1, RECENT_WINDOW + 10)])
    assert len(snap.recent) == RECENT_WINDOW and snap.recent[-1].event_id == f"e{RECENT_WINDOW + 9}"


def test_encode_decode_round_trip_uses_contract_fields() -> None:
    snap, _ = play([turn(1, unit(1, 2, 3)), turn(2, unit(3, 1)), turn(3, unit(0, 0, 1), threat=0.7)])
    fields = encode(snap, updated_at=1_766_426_645)
    public = {k for k in fields if not k.startswith("_")}
    assert public == {"health", "state", "turns", "updated_at", "min_sim", "last_sim"}
    assert all(isinstance(v, str) for v in fields.values())
    assert len(fields["_anchor"]) == 44  # 8 float32 = 32 bytes -> base64
    back = decode(fields)
    assert back.turns == snap.turns and back.state == snap.state and back.anchor_n == snap.anchor_n
    assert back.health == pytest.approx(snap.health, abs=1e-6)
    assert np.allclose(back.anchor_sum, snap.anchor_sum) and back.anchor_sum.dtype == np.float32
    assert [a.event_id for a in back.recent] == [a.event_id for a in snap.recent]
    assert decode({}) == Snapshot()
