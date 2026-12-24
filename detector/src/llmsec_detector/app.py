"""HTTP surface: routes, error shape, lifecycle."""

from __future__ import annotations

import asyncio
import gc
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from opentelemetry import trace
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import metrics
from .batching import QueueFullError
from .config import Settings
from .pii import UnknownEntityError, UnsupportedLanguageError
from .runtime import Runtime, load_engines
from .schemas import ErrorBody, ScanRequest, ScanResponse
from .telemetry import setup_logging, setup_tracing

log = logging.getLogger(__name__)

SCAN_PATH = "/v1/scan"
DEADLINE_HEADER = "x-llmsec-deadline-ms"


def _deadline_ms(header: str | None, backstop_ms: float) -> float:
    """The caller's remaining budget, never longer than the configured backstop.

    A missing, malformed or non-positive value falls back to the backstop:
    a bad header must not turn into an instant timeout.
    """
    try:
        asked = float(header) if header else 0.0
    except ValueError:
        return backstop_ms
    if not (asked > 0.0):  # also rejects NaN
        return backstop_ms
    return min(asked, backstop_ms)


@dataclass(slots=True)
class _State:
    runtime: Runtime | None = None
    ready: bool = False
    startup_error: str | None = None
    load_task: asyncio.Task[None] | None = field(default=None, repr=False)


def _error(status: int, kind: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"type": kind, "message": message}})


def _scan_error(status: int, kind: str, message: str) -> JSONResponse:
    metrics.REQUESTS.labels(status=str(status)).inc()
    return _error(status, kind, message)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    setup_logging(settings.log_level)
    state = _State()

    async def load() -> None:
        started = time.perf_counter()
        try:
            # Loading weights blocks for seconds; in a thread it leaves the
            # loop free to answer /healthz, so the orchestrator can tell
            # "still starting" from "hung".
            engines = await asyncio.to_thread(load_engines, settings)
            runtime = Runtime(settings, engines)
            await runtime.start()
        except Exception as exc:
            state.startup_error = f"{type(exc).__name__}: {exc}"
            log.exception("startup_failed")
            return
        state.runtime = runtime
        if settings.gc_freeze:
            # Everything alive now (model weights, the spaCy pipeline, the
            # recognisers) lives for the life of the process. Left in the
            # collector's oldest generation, each full collection walks all of
            # it with the GIL held; measured here as a 0.3 to 0.9 s pause of
            # every request about every 25 s. Freezing moves those objects out
            # of the collector's reach, so full collections only see request
            # garbage.
            gc.collect()
            gc.freeze()
        metrics.watch_gc()
        state.ready = True
        log.info(
            "ready",
            extra={
                "seconds": round(time.perf_counter() - started, 3),
                "stub": settings.stub,
                "device": settings.device,
                "models": runtime.scanner.model_names,
                "pii_engine": runtime.scanner.pii.engine_name,
                "tiering": settings.jailbreak_tiering,
                "redis": runtime.cache.redis_configured,
            },
        )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        state.load_task = asyncio.get_running_loop().create_task(load(), name="load-models")
        try:
            yield
        finally:
            state.ready = False
            await state.load_task
            if state.runtime is not None:
                await state.runtime.close()
            if provider is not None:
                provider.shutdown()

    app = FastAPI(
        title="llmsec-detector",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
    )
    app.state.detector = state
    provider = setup_tracing(app, settings.otlp_endpoint)

    @app.exception_handler(RequestValidationError)
    async def on_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # pydantic's error list can echo the offending input. Only locations
        # and messages are returned, so a rejected prompt is not reflected back
        # (or logged by whatever logs error bodies).
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'] if p != 'body') or 'body'}: {e['msg']}"
            for e in exc.errors()[:8]
        )
        if request.url.path == SCAN_PATH:
            metrics.REQUESTS.labels(status="422").inc()
        return _error(422, "validation_error", problems)

    @app.exception_handler(StarletteHTTPException)
    async def on_http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return _error(exc.status_code, "http_error", str(exc.detail))

    @app.post(
        SCAN_PATH,
        response_model=ScanResponse,
        response_model_exclude_none=True,
        responses={422: {"model": ErrorBody}, 500: {"model": ErrorBody}, 503: {"model": ErrorBody}},
    )
    async def scan(body: ScanRequest, request: Request) -> Response | ScanResponse:
        runtime = state.runtime
        if not state.ready or runtime is None:
            return _scan_error(503, "not_ready", state.startup_error or "models are still loading")

        span = trace.get_current_span()
        span.set_attribute("llmsec.request_id", body.request_id)
        span.set_attribute("llmsec.tenant_id", body.tenant_id)
        span.set_attribute("llmsec.direction", body.direction)
        span.set_attribute("llmsec.segments", len(body.segments))
        try:
            # The caller says how long it will wait (X-LLMSec-Deadline-Ms);
            # work still running after that is done for nobody and only
            # delays the queue behind it. The configured timeout is the
            # backstop for callers that send no deadline.
            budget_ms = _deadline_ms(request.headers.get(DEADLINE_HEADER), settings.request_timeout_ms)
            async with asyncio.timeout(budget_ms / 1000.0):
                response = await runtime.scanner.scan(body)
        except (UnknownEntityError, UnsupportedLanguageError) as exc:
            return _scan_error(422, "validation_error", str(exc))
        except QueueFullError as exc:
            return _scan_error(503, "overloaded", str(exc))
        except TimeoutError:
            return _scan_error(
                503, "deadline_exceeded", f"scan exceeded {budget_ms:.0f} ms"
            )
        except Exception as exc:
            # The message is the exception type only: exception text can
            # contain fragments of the input.
            log.exception("scan_failed", extra={"request_id": body.request_id})
            return _scan_error(500, "internal_error", type(exc).__name__)
        metrics.REQUESTS.labels(status="200").inc()
        return response

    @app.get("/healthz")
    async def healthz() -> Response:
        # Liveness: no dependencies. A failed model load is reported here so
        # the orchestrator restarts the process instead of leaving a replica
        # that is alive but can never become ready.
        if state.startup_error is not None:
            return _error(500, "startup_failed", state.startup_error)
        return JSONResponse({"status": "ok"})

    @app.get("/readyz")
    async def readyz() -> Response:
        runtime = state.runtime
        if not state.ready or runtime is None:
            return _error(503, "not_ready", state.startup_error or "models are still loading")
        # Redis is deliberately not part of readiness: the service is fully
        # functional without it (in-process cache only), and failing readiness
        # on a cache outage would turn a slowdown into an outage.
        return JSONResponse(
            {
                "status": "ready",
                "stub": settings.stub,
                "models": runtime.scanner.model_names,
                "pii_engine": runtime.scanner.pii.engine_name,
                "tiering": settings.jailbreak_tiering,
            }
        )

    @app.get("/metrics")
    async def prometheus() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app
