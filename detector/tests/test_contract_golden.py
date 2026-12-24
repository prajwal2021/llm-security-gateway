"""Contract test, provider side.

`docs/contracts/scan_request.golden.json` is written by the gateway's Go test
suite from the request type the gateway really sends. Validating it here and
answering it with the real app catches a gateway/detector mismatch before a
deploy does. The answer is published as `scan_response.golden.json`, which the
gateway's tests decode with the gateway's own response type.

Regenerate the response after an intended contract change:

    UPDATE_GOLDEN=1 uv run pytest tests/test_contract_golden.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from llmsec_detector.schemas import ScanRequest

CONTRACTS = Path(__file__).resolve().parents[2] / "docs" / "contracts"
REQUEST = CONTRACTS / "scan_request.golden.json"
RESPONSE = CONTRACTS / "scan_response.golden.json"


def _stable(doc: dict[str, Any]) -> dict[str, Any]:
    """Timings differ on every run; their keys are contract, their values are not."""
    out = json.loads(json.dumps(doc))
    out["timings_ms"] = dict.fromkeys(sorted(out.get("timings_ms", {})), 0.0)
    for result in out["results"]:
        for check in ("injection", "jailbreak"):
            if check in result:
                result[check]["cached"] = False
    return out


def test_gateway_request_is_valid_and_its_answer_is_the_published_response(client: TestClient) -> None:
    raw = REQUEST.read_bytes()
    request = ScanRequest.model_validate_json(raw)  # the gateway's bytes, this service's schema
    assert request.direction == "input" and len(request.segments) == 2

    response = client.post("/v1/scan", content=raw, headers={"Content-Type": "application/json"})
    assert response.status_code == 200
    got = _stable(response.json())

    assert got["request_id"] == request.request_id
    assert [r["id"] for r in got["results"]] == [s.id for s in request.segments]  # same order
    first = got["results"][0]
    # Offsets are code points: the text starts "naïve 😀 mail bob@example.com".
    email = next(e for e in first["pii"]["entities"] if e["type"] == "EMAIL_ADDRESS")
    assert request.segments[0].text[email["start"] : email["end"]] == "bob@example.com"

    if os.environ.get("UPDATE_GOLDEN") == "1":
        RESPONSE.write_text(json.dumps(got, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    assert RESPONSE.exists(), "run once with UPDATE_GOLDEN=1 to publish the response"
    assert got == json.loads(RESPONSE.read_text()), "response shape changed: update the golden file and the gateway"
