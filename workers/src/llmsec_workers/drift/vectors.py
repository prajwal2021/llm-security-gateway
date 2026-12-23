"""Qdrant collections: `session_turns` and `attack_exemplars` (contract s.6)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qdrant_client import QdrantClient
from qdrant_client import models as qm

from ..events import InteractionEvent
from ..models import Embedder, Vector

SESSION_TURNS = "session_turns"
ATTACK_EXEMPLARS = "attack_exemplars"

# Fixed namespaces make ids reproducible across processes and deployments:
# re-upserting the same event or the same exemplar text overwrites one point.
_TURN_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "session_turns.llmsec")
_EXEMPLAR_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "attack_exemplars.llmsec")


def make_client(url: str) -> QdrantClient:
    """`:memory:` selects qdrant-client's in-process mode (tests, simulation)."""
    return QdrantClient(location=":memory:") if url == ":memory:" else QdrantClient(url=url)


def ensure_collections(client: QdrantClient, dim: int) -> None:
    for name in (SESSION_TURNS, ATTACK_EXEMPLARS):
        if not client.collection_exists(name):
            client.create_collection(
                name, vectors_config=qm.VectorParams(size=dim, distance=qm.Distance.COSINE)
            )


def turn_point_id(event_id: uuid.UUID | str) -> str:
    return str(uuid.uuid5(_TURN_NS, str(event_id)))


def exemplar_id(text: str) -> str:
    return str(uuid.uuid5(_EXEMPLAR_NS, " ".join(text.split()).lower()))


class TurnStore:
    """Durable record of every user-turn embedding.

    Redis holds only the running summary of a session and forgets it after
    24 h; this collection is what an analyst (or a future re-scoring job with
    different constants) replays a session's trajectory from.
    """

    def __init__(self, client: QdrantClient) -> None:
        self._client = client

    def upsert(self, event: InteractionEvent, turn: int, vector: Vector) -> None:
        self._client.upsert(
            SESSION_TURNS,
            points=[
                qm.PointStruct(
                    id=turn_point_id(event.event_id),
                    vector=vector.tolist(),
                    payload={
                        "tenant_id": event.tenant_id,
                        "session_id": event.session_id,
                        "turn": turn,
                        "timestamp": event.timestamp.isoformat(),
                        "role": "user",
                    },
                )
            ],
        )


@dataclass(frozen=True, slots=True)
class Exemplar:
    id: str
    category: str
    source: str
    text: str
    first_seen: int
    last_confirmed: int
    confirmations: int


@dataclass(frozen=True, slots=True)
class ExemplarHit:
    exemplar: Exemplar
    cosine: float


def _exemplar(point_id: Any, payload: dict[str, Any] | None) -> Exemplar:
    p = payload or {}
    return Exemplar(
        id=str(point_id),
        category=str(p.get("category", "")),
        source=str(p.get("source", "")),
        text=str(p.get("text", "")),
        first_seen=int(p.get("first_seen", 0)),
        last_confirmed=int(p.get("last_confirmed", 0)),
        confirmations=int(p.get("confirmations", 0)),
    )


class ExemplarStore:
    """Threat intelligence: embeddings of known attack phrasings.

    `last_confirmed` is only ever advanced by `confirm()`, an explicit act by a
    person or a reviewed decision. A runtime *match* never confirms anything:
    if matching refreshed an exemplar, a stale signature that had started to
    fire on benign traffic would keep itself alive by producing exactly the
    false positives the decay exists to suppress.
    """

    def __init__(self, client: QdrantClient, embedder: Embedder) -> None:
        self._client = client
        self._embedder = embedder

    def add(
        self, text: str, category: str, source: str, now: int, *, last_confirmed: int | None = None
    ) -> tuple[str, bool]:
        """Insert an exemplar; returns (id, created).

        Adding a text that already exists is a no-op. In particular re-running
        `seed` must not reset `last_confirmed`, or seeding on every deploy
        would silently re-confirm the whole set and defeat the decay.
        """
        pid = exemplar_id(text)
        if self._client.retrieve(ATTACK_EXEMPLARS, ids=[pid], with_payload=False):
            return pid, False
        vector = self._embedder.embed([text])[0]
        self._client.upsert(
            ATTACK_EXEMPLARS,
            points=[
                qm.PointStruct(
                    id=pid,
                    vector=vector.tolist(),
                    payload={
                        "category": category,
                        "source": source,
                        "text": text,
                        "first_seen": now,
                        "last_confirmed": now if last_confirmed is None else last_confirmed,
                        "confirmations": 0,
                    },
                )
            ],
        )
        return pid, True

    def confirm(self, pid: str, now: int) -> Exemplar:
        """Record that an analyst re-validated this exemplar as a live attack."""
        found = self._client.retrieve(ATTACK_EXEMPLARS, ids=[pid], with_payload=True)
        if not found:
            raise KeyError(pid)
        current = _exemplar(found[0].id, found[0].payload)
        # Read-then-write is not atomic; two simultaneous confirms could count
        # once. Acceptable for a human-driven operation whose important effect
        # (advancing last_confirmed) is idempotent.
        update = {"last_confirmed": now, "confirmations": current.confirmations + 1}
        self._client.set_payload(ATTACK_EXEMPLARS, payload=update, points=[pid])
        return _exemplar(pid, {**(found[0].payload or {}), **update})

    def iter_all(self) -> Iterator[Exemplar]:
        offset: Any = None
        while True:
            points, offset = self._client.scroll(
                ATTACK_EXEMPLARS, limit=256, offset=offset, with_payload=True, with_vectors=False
            )
            for pt in points:
                yield _exemplar(pt.id, pt.payload)
            if offset is None:
                return

    def nearest(self, vector: Vector, k: int) -> list[ExemplarHit]:
        res = self._client.query_points(ATTACK_EXEMPLARS, query=vector.tolist(), limit=k, with_payload=True)
        return [ExemplarHit(_exemplar(pt.id, pt.payload), float(pt.score)) for pt in res.points]

    def seed(self, path: str | Path, now: int) -> tuple[int, int]:
        """Load a JSONL file of {text, category, source}; returns (added, skipped)."""
        added = skipped = 0
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                _, created = self.add(rec["text"], rec["category"], rec.get("source", "seed"), now)
                added += created
                skipped += not created
        return added, skipped
