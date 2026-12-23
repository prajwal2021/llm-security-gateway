"""Contract test, consumer side.

`docs/contracts/interaction_event.golden.json` is written by the gateway's Go
test suite from the gateway's own event type. Parsing it here with the
workers' model, and pushing it through everything the workers do with an
event, is what catches a producer/consumer mismatch before a deploy does.
"""

from __future__ import annotations

import json
from pathlib import Path

from llmsec_workers.clickhouse import INTERACTION_COLUMNS, interaction_row
from llmsec_workers.dispatcher.core import parse_event
from llmsec_workers.events import InteractionEvent

GOLDEN = Path(__file__).resolve().parents[2] / "docs" / "contracts" / "interaction_event.golden.json"


def test_gateway_event_parses_with_the_workers_model() -> None:
    raw = GOLDEN.read_bytes()
    doc = json.loads(raw)
    e = parse_event(raw)  # the exact function the dispatcher runs on a Kafka record

    assert e.schema_version == 1
    assert (e.tenant_id, e.session_id, e.decision) == ("acme", "sess-42", "redact")
    assert str(e.event_id) == doc["event_id"]
    # Go emits nanoseconds; ClickHouse and Python keep microseconds.
    assert e.timestamp.microsecond == 123456
    assert e.detections.pii_entities == {"EMAIL_ADDRESS": 1, "PERSON": 2}
    assert e.detections.injection_score == doc["detections"]["injection_score"]
    assert e.usage.completion_tokens == 40
    assert [a.outcome for a in e.attempts] == ["breaker_open", "ok"]
    # Text survives byte for byte, including markup and non-ASCII.
    assert e.prompt == doc["prompt"] and "☕" in e.prompt and "<b>" in e.prompt


def test_every_field_the_gateway_sends_is_known_or_deliberately_ignored() -> None:
    """A new gateway field must be a decision here, not an accident."""
    doc = json.loads(GOLDEN.read_text())
    modelled = set(InteractionEvent.model_fields)
    # Present on the wire, intentionally not consumed by the workers (yet).
    ignored = {"shadow"}
    unknown = set(doc) - modelled - ignored
    assert not unknown, f"gateway sends fields the workers neither model nor list as ignored: {unknown}"
    missing = {n for n, f in InteractionEvent.model_fields.items() if f.is_required()} - set(doc)
    assert not missing, f"workers require fields the gateway does not send: {missing}"


def test_gateway_event_maps_to_a_complete_clickhouse_row() -> None:
    row = interaction_row(parse_event(GOLDEN.read_bytes()))
    assert len(row) == len(INTERACTION_COLUMNS)
    cols = dict(zip(INTERACTION_COLUMNS, row, strict=True))
    assert cols["decision"] == "redact" and cols["provider"] == "mock-secondary"
    assert cols["pii_entity_count"] == 3
    assert cols["attempts"] == 2 and cols["failed_over"] == 1
    assert cols["secrets_masked"] == 1 and cols["session_state"] == "degraded"
