from __future__ import annotations

from importlib.metadata import entry_points
from types import SimpleNamespace
from typing import Any

import pytest

from llmsec_workers.events import InteractionEvent
from llmsec_workers.scorers import Scorer, ScoreResult, ScorerRegistry, registry
from llmsec_workers.scorers import base as base_module
from llmsec_workers.scorers.base import UnknownScorerError

from .conftest import make_event


class LengthScorer:
    name = "length"
    instances = 0

    def __init__(self) -> None:
        type(self).instances += 1

    def applies(self, event: InteractionEvent) -> bool:
        return event.has_response

    def score(self, event: InteractionEvent) -> ScoreResult:
        return ScoreResult(min(1.0, len(event.response) / 100), "len")


def _no_plugins(monkeypatch: pytest.MonkeyPatch, eps: list[Any] | None = None) -> None:
    monkeypatch.setattr(base_module, "entry_points", lambda group: eps or [])


def test_register_and_lazy_single_instantiation(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_plugins(monkeypatch)
    LengthScorer.instances = 0
    reg = ScorerRegistry()
    assert reg.register(LengthScorer) is LengthScorer  # usable as a decorator
    assert LengthScorer.instances == 0  # registering loads nothing
    a, b = reg.get("length"), reg.get("length")
    assert a is b and LengthScorer.instances == 1
    assert isinstance(a, Scorer)
    assert reg.names() == ["length"]


def test_duplicate_name_and_missing_name_are_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    _no_plugins(monkeypatch)
    reg = ScorerRegistry()
    reg.register(LengthScorer)
    reg.register(LengthScorer)  # same class again is fine (module re-import)

    class Other:
        name = "length"

    with pytest.raises(ValueError):
        reg.register(Other)
    with pytest.raises(TypeError):
        reg.register(type("Nameless", (), {}))
    with pytest.raises(UnknownScorerError):
        reg.get("nope")


def test_entry_point_discovery_and_broken_plugin_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> Any:
        raise ImportError("plugin has a missing dependency")

    eps = [
        SimpleNamespace(name="length", load=lambda: LengthScorer),
        SimpleNamespace(name="broken", load=broken),
    ]
    _no_plugins(monkeypatch, eps)
    reg = ScorerRegistry()
    assert reg.names() == ["length"]
    # The dispatcher-facing call: no scorer is named by the caller's code.
    assert reg.applicable(make_event(1), enabled=("length", "not-installed")) == ["length"]
    assert reg.applicable(make_event(1, decision="block", response=""), enabled=("length",)) == []


def test_builtin_scorers_are_installed_as_entry_points() -> None:
    names = {ep.name for ep in entry_points(group="llmsec.scorers")}
    assert names >= {"toxicity", "hallucination", "relevance", "drift"}
    assert set(registry.names()) >= names


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({}, {"toxicity", "hallucination", "relevance", "drift"}),
        ({"context": []}, {"toxicity", "relevance", "drift"}),
        ({"context": ["  "]}, {"toxicity", "relevance", "drift"}),
        ({"decision": "block", "response": ""}, {"drift"}),
        ({"session_id": ""}, {"toxicity", "hallucination", "relevance"}),
        ({"decision": "block", "response": "", "session_id": ""}, set()),
    ],
)
def test_builtin_applicability_rules(over: dict[str, Any], expected: set[str]) -> None:
    # `applies` must not load a model: this runs in the dispatcher.
    got = registry.applicable(make_event(1, **over), ("toxicity", "hallucination", "relevance", "drift"))
    assert set(got) == expected
