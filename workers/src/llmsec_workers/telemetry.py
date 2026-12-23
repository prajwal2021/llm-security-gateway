"""OpenTelemetry setup and W3C context plumbing.

Trace path (contract section 9): gateway -> Kafka record headers -> dispatcher
-> Celery task headers -> scorer span. Spans carry identifiers and numbers
only; prompt/response text never becomes a span attribute.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.propagate import set_global_textmap
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

_PROPAGATOR = TraceContextTextMapPropagator()
_W3C_KEYS = ("traceparent", "tracestate")


def configure_tracing(service_name: str, otlp_endpoint: str) -> None:
    """Install an OTLP exporter, or leave the API's no-op tracer in place.

    With an empty endpoint nothing is installed: `trace.get_tracer()` then
    returns non-recording spans, but context extraction/injection still works,
    so trace ids keep flowing through this service to instrumented neighbours.
    """
    set_global_textmap(_PROPAGATOR)
    if not otlp_endpoint:
        return
    # Imported lazily: the exporter pulls in grpc, which the simulation and
    # the unit tests have no reason to load.
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    # The collector is a cluster-local plaintext endpoint. Without an explicit
    # scheme the gRPC exporter assumes TLS and every export fails with
    # UNAVAILABLE, so anything that is not https:// is sent insecure. This is
    # the same rule the gateway and the detector apply, which lets all four
    # services share one OTEL_EXPORTER_OTLP_ENDPOINT value.
    exporter = OTLPSpanExporter(endpoint=otlp_endpoint, insecure=not otlp_endpoint.startswith("https"))
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)


def carrier_from_kafka_headers(headers: Iterable[tuple[str, bytes | None]] | None) -> dict[str, str]:
    """Pick the W3C headers out of a Kafka record's header list."""
    carrier: dict[str, str] = {}
    for key, value in headers or ():
        if key in _W3C_KEYS and value:
            carrier[key] = value.decode("utf-8", "replace")
    return carrier


def extract(carrier: Mapping[str, str]) -> otel_context.Context:
    return _PROPAGATOR.extract(carrier)


def inject(ctx: otel_context.Context | None = None) -> dict[str, str]:
    carrier: dict[str, str] = {}
    _PROPAGATOR.inject(carrier, context=ctx)
    return carrier
