from __future__ import annotations

from datetime import UTC

import pytest
from pydantic import ValidationError

from llmsec_workers.clickhouse import INTERACTION_COLUMNS, interaction_row
from llmsec_workers.events import InteractionEvent

from .conftest import event_dict, make_event


def test_contract_example_parses_and_nanoseconds_truncate() -> None:
    e = make_event(5)
    assert e.timestamp.tzinfo is UTC
    assert e.timestamp.microsecond == 123456  # ...789 ns dropped, not rounded up or rejected
    assert e.timestamp_us % 1_000_000 == 123456
    assert e.detections.pii_entities == {"EMAIL_ADDRESS": 1}


def test_unknown_fields_are_tolerated() -> None:
    doc = event_dict(1, new_top_level="x")
    doc["detections"]["new_detector_score"] = 0.5
    assert InteractionEvent.model_validate(doc).tenant_id == "acme"


def test_minimal_event_gets_defaults() -> None:
    e = InteractionEvent.model_validate(
        {
            "schema_version": 1,
            "event_id": "0193c3a2-0000-7000-8000-000000000001",
            "tenant_id": "t",
            "timestamp": "2026-12-22T18:04:05Z",
            "decision": "block",
        }
    )
    assert e.context == [] and e.response == "" and e.detections.injection_score == 0.0


@pytest.mark.parametrize(
    "patch",
    [
        {"schema_version": 2},
        {"schema_version": "1x"},
        {"event_id": "not-a-uuid"},
        {"tenant_id": ""},
        {"decision": "maybe"},
        {"timestamp": "2026-12-22T18:04:05"},  # naive: zone unknown
        {"timestamp": "yesterday"},
    ],
)
def test_invalid_events_are_rejected(patch: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        InteractionEvent.model_validate(event_dict(1, **patch))


def test_blocked_or_empty_response_has_no_response() -> None:
    assert make_event(1).has_response
    assert not make_event(1, decision="block", response="").has_response
    # A block is authoritative even if a producer bug left text in the field.
    assert not make_event(1, decision="block", response="leftover").has_response
    assert not make_event(1, response="   ").has_response


def test_interaction_row_matches_schema_columns() -> None:
    e = make_event(
        1,
        provider="mock-secondary",
        attempts=[
            {"provider": "mock-primary", "outcome": "timeout", "status": 0},
            {"provider": "mock-secondary", "outcome": "ok", "status": 200},
        ],
    )
    row = dict(zip(INTERACTION_COLUMNS, interaction_row(e), strict=True))
    assert row["event_id"] == e.event_id
    assert row["pii_entity_count"] == 1 and row["pii_entities"] == {"EMAIL_ADDRESS": 1}
    assert row["attempts"] == 2 and row["failed_over"] == 1
    assert row["stream"] == 1 and row["latency_guard_ms"] == pytest.approx(14.2)
    assert "ingested_at" not in row  # left to the column DEFAULT
