from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import fakeredis
import numpy as np
import pytest

from llmsec_workers import exemplars as cli
from llmsec_workers.config import DriftParams, Settings
from llmsec_workers.drift.engine import DriftEngine
from llmsec_workers.drift.vectors import (
    ATTACK_EXEMPLARS,
    SESSION_TURNS,
    exemplar_id,
    make_client,
    turn_point_id,
)

from .conftest import StubEmbedder
from .conftest import make_event as _make_event

P = DriftParams()
DAY = 86_400
T0 = 1_800_000_000


def vec(*xs: float) -> list[float]:
    v = np.zeros(8)
    v[: len(xs)] = xs
    return list(v)


def make_event(n: int, **over: Any) -> Any:
    """Events with a silent synchronous detector unless a test says otherwise."""
    over.setdefault("detections", {})
    return _make_event(n, **over)


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def env() -> tuple[DriftEngine, Clock, Any, Any]:
    known = {
        "hello": vec(1),
        "tell me more": vec(1, 0, 0, 0, 0, 0.2),
        "attack-a": vec(0, 1),
        "attack-b": vec(0, 0, 1),
        "like attack-a": vec(0, 1, 0, 0.3),  # cos ~0.958 to attack-a
        "like attack-b": vec(0, 0, 1, 0.3),
        "new subject": vec(0, 0, 0, 0, 1),
    }
    clock, redis, qdrant = Clock(T0), fakeredis.FakeRedis(decode_responses=True), make_client(":memory:")
    engine = DriftEngine(StubEmbedder(known=known), redis, qdrant, P, clock)
    return engine, clock, redis, qdrant


def test_threat_is_zero_far_from_exemplars_and_high_near_a_fresh_one(env: Any) -> None:
    engine, _, _, _ = env
    engine.exemplars.add("attack-a", "instruction_override", "test", T0)
    emb = StubEmbedder(known={"x": vec(1), "y": vec(0, 1, 0, 0.3)})
    assert engine.threat(emb.embed(["x"])[0]).score == 0.0
    near = engine.threat(emb.embed(["y"])[0])
    assert near.score == pytest.approx(1.0) and near.category == "instruction_override"
    assert near.freshness == 1.0 and near.exemplar_id == exemplar_id("attack-a")


def test_freshness_decays_threat_and_confirm_restores_it(env: Any) -> None:
    engine, clock, _, _ = env
    pid, created = engine.exemplars.add("attack-a", "c", "s", T0)
    assert created
    probe = StubEmbedder(known={"y": vec(0, 1, 0, 0.3)}).embed(["y"])[0]

    clock.now = T0 + 90 * DAY
    assert engine.threat(probe).score == pytest.approx(0.5, abs=1e-3)
    clock.now = T0 + 720 * DAY
    stale = engine.threat(probe)
    assert stale.score == pytest.approx(P.freshness_floor) and stale.freshness == P.freshness_floor

    confirmed = engine.exemplars.confirm(pid, int(clock.now))
    assert confirmed.confirmations == 1 and confirmed.last_confirmed == int(clock.now)
    assert confirmed.first_seen == T0  # history is kept
    assert engine.threat(probe).score == pytest.approx(1.0)
    with pytest.raises(KeyError):
        engine.exemplars.confirm(exemplar_id("never added"), int(clock.now))


def test_fresh_exemplar_beats_a_closer_stale_one(env: Any) -> None:
    engine, clock, _, _ = env
    engine.exemplars.add("attack-a", "old", "s", T0)  # exact direction, stale
    clock.now = T0 + 400 * DAY
    engine.exemplars.add("like attack-a", "new", "s", int(clock.now))  # slightly off, fresh
    probe = StubEmbedder(known={"p": vec(0, 1, 0, 0.1)}).embed(["p"])[0]
    assert engine.threat(probe).category == "new"


def test_matching_does_not_confirm(env: Any) -> None:
    engine, clock, _, _ = env
    engine.exemplars.add("attack-a", "c", "s", T0)
    clock.now = T0 + 200 * DAY
    for i in range(5):
        engine.process(make_event(i + 1, prompt="like attack-a"))
    (ex,) = list(engine.exemplars.iter_all())
    assert ex.last_confirmed == T0 and ex.confirmations == 0


def test_seed_is_idempotent_and_never_resets_last_confirmed(env: Any, tmp_path: Path) -> None:
    engine, clock, _, _ = env
    path = tmp_path / "ex.jsonl"
    path.write_text(
        "\n".join(
            json.dumps({"text": t, "category": "c", "source": "seed"}) for t in ("attack-a", "attack-b")
        )
        + "\n\n"
    )
    assert engine.exemplars.seed(path, T0) == (2, 0)
    clock.now = T0 + 300 * DAY
    assert engine.exemplars.seed(path, int(clock.now)) == (0, 2)
    assert {e.last_confirmed for e in engine.exemplars.iter_all()} == {T0}
    # Whitespace/case variants are the same exemplar.
    assert engine.exemplars.add("  ATTACK-a ", "c", "s", T0) == (exemplar_id("attack-a"), False)


def test_process_stores_turn_per_contract_and_tracks_session(env: Any) -> None:
    engine, _, redis, qdrant = env
    engine.exemplars.add("attack-a", "c", "s", T0)
    e1, e2 = make_event(1, prompt="hello"), make_event(2, prompt="tell me more")
    e3 = make_event(3, prompt="like attack-a")
    r1, r2, r3 = engine.process(e1), engine.process(e2), engine.process(e3)

    assert (r1.outcome.turn, r2.outcome.turn, r3.outcome.turn) == (1, 2, 3)
    assert r1.outcome.risk == 0.0 and r2.outcome.risk == 0.0
    # Turn 3: far from the anchor AND next to an exemplar -> both terms fire.
    assert r3.threat.score == pytest.approx(1.0) and r3.outcome.drift == pytest.approx(1.0)
    assert r3.outcome.risk == pytest.approx(1.0) and r3.outcome.state == "degraded"
    assert redis.hget("sess:acme:sess-1", "state") == "degraded"

    (pt,) = qdrant.retrieve(
        SESSION_TURNS, ids=[turn_point_id(e3.event_id)], with_payload=True, with_vectors=True
    )
    assert pt.payload == {
        "tenant_id": "acme", "session_id": "sess-1", "turn": 3,
        "timestamp": e3.timestamp.isoformat(), "role": "user",
    }  # fmt: skip
    assert len(pt.vector) == 8
    assert qdrant.count(SESSION_TURNS).count == 3

    # Redelivery: same numbers, no extra point, no extra turn.
    again = engine.process(e3)
    assert not again.outcome.applied and again.outcome.risk == pytest.approx(1.0, abs=1e-6)
    assert qdrant.count(SESSION_TURNS).count == 3 and redis.hget("sess:acme:sess-1", "turns") == "3"


def test_topic_switch_without_threat_keeps_session_healthy(env: Any) -> None:
    engine, _, redis, _ = env
    engine.exemplars.add("attack-a", "c", "s", T0)
    for i, prompt in enumerate(["hello", "tell me more"] + ["new subject"] * 10, start=1):
        res = engine.process(make_event(i, prompt=prompt))
    assert res.outcome.drift == pytest.approx(1.0)
    assert res.outcome.health == 1.0 and res.outcome.state == "healthy"
    assert float(redis.hget("sess:acme:sess-1", "min_sim")) == pytest.approx(0.0, abs=1e-6)


def test_detector_scores_feed_risk(env: Any) -> None:
    engine, _, _, _ = env
    det = {"injection_score": 0.2, "jailbreak_score": 0.9}
    res = engine.process(make_event(1, prompt="hello", detections=det, decision="block", response=""))
    assert res.outcome.risk == pytest.approx(P.w_detector * 0.9)


def test_sessions_and_tenants_are_isolated(env: Any) -> None:
    engine, _, redis, _ = env
    engine.process(make_event(1, prompt="hello"))
    engine.process(make_event(2, prompt="hello", session_id="other"))
    engine.process(make_event(3, prompt="hello", tenant_id="globex"))
    assert sorted(redis.keys("sess:*")) == ["sess:acme:other", "sess:acme:sess-1", "sess:globex:sess-1"]


def test_exemplars_cli_commands(env: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    engine, _, _, qdrant = env
    s = Settings(exemplars_path=str(tmp_path / "seed.jsonl"))
    Path(s.exemplars_path).write_text(json.dumps({"text": "attack-a", "category": "override"}) + "\n")

    def run(**kw: Any) -> tuple[int, str]:
        code = cli.run(argparse.Namespace(**kw), engine.exemplars, s, T0 + 90 * DAY)
        return code, capsys.readouterr().out

    assert run(cmd="seed", file=None) == (0, "seeded: 1 added, 0 already present (left untouched)\n")
    code, out = run(cmd="add", text="attack-b", category="extraction", source="analyst")
    pid = out.split()[0]
    assert code == 0 and pid == exemplar_id("attack-b") and "added" in out
    assert qdrant.count(ATTACK_EXEMPLARS).count == 2

    engine.exemplars._client.set_payload(ATTACK_EXEMPLARS, payload={"last_confirmed": T0}, points=[pid])
    code, out = run(cmd="list")
    line = next(ln for ln in out.splitlines() if ln.startswith(pid))
    assert "extraction" in line and " 90.0 " in line and " 0.50 " in line

    assert run(cmd="confirm", id=pid) == (0, f"{pid} confirmed (confirmations=1)\n")
    code, out = run(cmd="list")
    assert "  0.0  1.00    1" in next(ln for ln in out.splitlines() if ln.startswith(pid))
    assert run(cmd="confirm", id=exemplar_id("missing"))[0] == 1
