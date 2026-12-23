from __future__ import annotations

import time
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from llmsec_detector.app import create_app
from llmsec_detector.config import Settings


def stub_settings(**overrides: str) -> Settings:
    """Settings for stub mode, built from an explicit env so the developer's
    shell (REDIS_URL, OTEL_...) cannot leak into the tests."""
    env = {"DETECTOR_STUB": "1", "LOG_LEVEL": "WARNING"}
    env.update(overrides)
    return Settings.from_env(env)


def wait_ready(client: TestClient, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if client.get("/readyz").status_code == 200:
            return
        time.sleep(0.02)
    raise AssertionError(f"service not ready: {client.get('/readyz').text}")


@pytest.fixture(scope="session")
def client() -> Iterator[TestClient]:
    with TestClient(create_app(stub_settings())) as test_client:
        wait_ready(test_client)
        yield test_client


def scan_body(*texts: str, checks: list[str] | None = None, **extra: object) -> dict[str, object]:
    return {
        "request_id": "req-1",
        "tenant_id": "acme",
        "direction": "input",
        "checks": ["injection", "jailbreak", "pii"] if checks is None else checks,
        "segments": [{"id": f"m{i}", "role": "user", "text": t} for i, t in enumerate(texts)],
        **extra,
    }
