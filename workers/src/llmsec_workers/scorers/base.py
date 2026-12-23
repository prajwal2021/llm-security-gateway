"""Scorer interface and registry.

A scorer is a class with a `name`, a cheap `applies(event)` predicate and a
`score(event)` method. Two ways to make one known to the pipeline:

* `@register` on the class (built-ins, or any module that gets imported), and
* an entry point in the `llmsec.scorers` group, for third-party packages:
  installing the package is enough, no code here changes.

The dispatcher asks the registry which scorers apply to an event and enqueues
one task per answer; the worker asks it for the scorer by name. Neither knows
any scorer by name, which is what keeps "add a scorer" a one-file change.

`applies` runs in the dispatcher's hot loop (no models loaded there), so it
must be pure and cheap; all heavy state belongs in `score`, loaded lazily.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from typing import Any, Protocol, TypeVar, runtime_checkable

from ..events import InteractionEvent

log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "llmsec.scorers"


@dataclass(frozen=True, slots=True)
class ScoreResult:
    score: float  # in [0, 1]; higher = more of what the scorer is named after
    label: str  # low-cardinality bucket, stored as LowCardinality(String)
    model: str = ""
    details: dict[str, Any] = field(default_factory=dict)  # JSON-serialisable, no raw text


@runtime_checkable
class Scorer(Protocol):
    name: str

    def applies(self, event: InteractionEvent) -> bool: ...

    def score(self, event: InteractionEvent) -> ScoreResult: ...


S = TypeVar("S", bound=type)


class UnknownScorerError(KeyError):
    """A task named a scorer this worker does not have (not worth retrying)."""


class ScorerRegistry:
    """Maps names to scorer classes; instantiates each at most once.

    Classes, not instances, are registered so that importing a scorer module
    is free: models load on first `score`, inside the worker process only.
    """

    def __init__(self) -> None:
        self._classes: dict[str, type] = {}
        self._instances: dict[str, Scorer] = {}
        self._lock = threading.Lock()
        self._discovered = False

    def register(self, cls: S) -> S:
        name = getattr(cls, "name", None)
        if not isinstance(name, str) or not name:
            raise TypeError(f"{cls!r} must define a non-empty class attribute `name`")
        existing = self._classes.get(name)
        if existing is not None and existing is not cls:
            raise ValueError(f"scorer name {name!r} already registered by {existing!r}")
        self._classes[name] = cls
        return cls

    def discover(self) -> None:
        """Load every `llmsec.scorers` entry point (idempotent).

        A plugin that fails to import is logged and skipped: one broken
        third-party package must not take the whole pipeline down.
        """
        with self._lock:
            if self._discovered:
                return
            for ep in entry_points(group=ENTRY_POINT_GROUP):
                try:
                    self.register(ep.load())
                except Exception:
                    log.exception("scorer plugin failed to load", extra={"entry_point": ep.name})
            self._discovered = True

    def names(self) -> list[str]:
        self.discover()
        return sorted(self._classes)

    def get(self, name: str) -> Scorer:
        self.discover()
        with self._lock:
            inst = self._instances.get(name)
            if inst is None:
                if name not in self._classes:
                    raise UnknownScorerError(f"unknown scorer {name!r}; known: {sorted(self._classes)}")
                inst = self._classes[name]()
                self._instances[name] = inst
            return inst

    def applicable(self, event: InteractionEvent, enabled: Iterable[str]) -> list[str]:
        """Names of enabled, registered scorers that want this event."""
        self.discover()
        return [n for n in enabled if n in self._classes and self.get(n).applies(event)]


registry = ScorerRegistry()
register = registry.register
