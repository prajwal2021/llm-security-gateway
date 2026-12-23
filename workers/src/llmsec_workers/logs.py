"""Structured JSON logging.

Policy enforced by convention and by review: log identifiers (event_id,
tenant_id, session_id) and numbers, never prompt/response/context text. The
event text is redacted upstream, but logs have a wider audience and a longer
life than the data plane, so it stays out regardless.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

_STD = frozenset(logging.LogRecord("", 0, "", 0, "", None, None).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extras = {k: v for k, v in record.__dict__.items() if k not in _STD}
        # Celery attaches the task's arguments to its own "received" and
        # "succeeded" records. For this worker the argument *is* the event,
        # prompt and response included, so only the identifying fields of
        # Celery's payload are kept.
        if record.name.startswith("celery") and isinstance(extras.get("data"), dict):
            extras["data"] = {k: extras["data"][k] for k in ("id", "name", "runtime") if k in extras["data"]}
        out.update(extras)
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


def configure_logging(level: str = "INFO") -> None:
    # sys.__stdout__, not sys.stdout: a Celery worker replaces sys.stdout with a
    # proxy that forwards writes *into the logging system*. A root handler
    # that writes to that proxy feeds its own output back to itself; Celery's
    # recursion guard then drops the record, and the worker runs normally
    # while logging nothing at all.
    handler = logging.StreamHandler(sys.__stdout__)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
