"""Dead-letter publishing to `llm.interactions.dlq` (contract section 3).

Used by the dispatcher for poison records and by the scorer for tasks that
exhausted their retries. A dead letter carries the original key and value
plus `dlq_reason` and `dlq_stage`, so it can be inspected and replayed onto
the main topic once the cause is fixed.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol

from pydantic import ValidationError

Headers = Sequence[tuple[str, bytes | None]]


class DeadLetters(Protocol):
    def send(
        self, key: bytes | None, value: bytes | None, headers: Headers, reason: str, stage: str
    ) -> None: ...

    def flush(self) -> None:
        """Block until everything sent so far is acknowledged; raise otherwise."""
        ...


class DeadLetterError(RuntimeError):
    pass


def describe_validation_error(exc: ValidationError) -> str:
    """Field paths and error types only.

    str(ValidationError) echoes the offending input, which here could be
    prompt text; a DLQ header (and the log line next to it) must not carry it.
    """
    parts = [
        f"{'.'.join(str(x) for x in err['loc']) or '<root>'}:{err['type']}"
        for err in exc.errors(include_input=False, include_url=False)
    ]
    return "schema: " + ", ".join(parts[:8])


class KafkaDeadLetters:
    def __init__(self, brokers: str, topic: str, flush_timeout_s: float = 10.0) -> None:
        from confluent_kafka import Producer

        # acks=all + idempotence: a dead letter is the only remaining copy of
        # a record we are about to commit past, so it gets the strongest
        # produce guarantee Kafka offers.
        self._producer = Producer({"bootstrap.servers": brokers, "enable.idempotence": True, "acks": "all"})
        self._topic = topic
        self._timeout = flush_timeout_s
        self._errors: list[str] = []

    def _on_delivery(self, err: Any, _msg: Any) -> None:
        if err is not None:
            self._errors.append(str(err))

    def send(self, key: bytes | None, value: bytes | None, headers: Headers, reason: str, stage: str) -> None:
        out: list[tuple[str, str | bytes | None]] = [(k, v) for k, v in headers if not k.startswith("dlq_")]
        out += [("dlq_reason", reason[:512].encode()), ("dlq_stage", stage.encode())]
        self._producer.produce(self._topic, key=key, value=value, headers=out, on_delivery=self._on_delivery)

    def flush(self) -> None:
        remaining = self._producer.flush(self._timeout)
        errors, self._errors = self._errors, []
        if remaining or errors:
            raise DeadLetterError(f"{remaining} dead letters unacknowledged; errors={errors[:3]}")
