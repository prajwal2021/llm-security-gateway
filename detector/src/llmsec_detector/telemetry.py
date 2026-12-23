"""Tracing and logging setup.

Two rules hold everywhere in this service: prompt text never goes into a span
attribute, and prompt text never goes into a log line. Traces and logs are
shipped to systems with wider access and longer retention than the request
path, so only ids, counts, scores and timings leave the process.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider

SERVICE_NAME = "llmsec-detector"

# Attributes of a LogRecord that are plumbing, not payload.
# `color_message` is uvicorn's ANSI-coloured duplicate of the message.
_RESERVED = frozenset(vars(logging.makeLogRecord({}))) | {
    "message",
    "asctime",
    "taskName",
    "color_message",
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "service": SERVICE_NAME,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        context = trace.get_current_span().get_span_context()
        if context.is_valid:
            entry["trace_id"] = format(context.trace_id, "032x")
            entry["span_id"] = format(context.span_id, "016x")
        entry.update({k: v for k, v in vars(record).items() if k not in _RESERVED})
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def setup_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # Presidio logs at WARNING for every recognizer skipped for a language.
    logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)


def setup_tracing(app: FastAPI, otlp_endpoint: str) -> TracerProvider | None:
    """Export spans over OTLP gRPC, or do nothing when no endpoint is set.

    With no endpoint no provider is installed, so `trace.get_tracer` hands out
    the API's no-op tracer and the span calls in the request path cost a few
    attribute lookups. The exporter imports are deferred for the same reason:
    a process that does not trace should not import gRPC.
    """
    if not otlp_endpoint:
        return None

    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": SERVICE_NAME}))
    provider.add_span_processor(
        BatchSpanProcessor(
            OTLPSpanExporter(endpoint=otlp_endpoint, insecure=not otlp_endpoint.startswith("https"))
        )
    )
    trace.set_tracer_provider(provider)
    # The instrumentation extracts W3C `traceparent`/`tracestate` from the
    # request, so the server span becomes a child of the gateway's span.
    FastAPIInstrumentor.instrument_app(
        app, tracer_provider=provider, excluded_urls="healthz,readyz,metrics"
    )
    return provider
