"""Prometheus metrics (names fixed by docs/CONTRACTS.md section 8) and the
admin HTTP endpoint every service exposes.

Both processes are single-process by design (the dispatcher is one consumer
loop; the scorer runs Celery's thread pool), so the default in-memory registry
is correct and no multiprocess directory is needed.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

DISPATCHER_EVENTS = Counter(
    "llmsec_dispatcher_events_total",
    "Records handled by the dispatcher, by outcome.",
    ["result"],  # ok | dlq | retry
)
DISPATCHER_LAG = Gauge(
    "llmsec_dispatcher_lag",
    "High watermark minus consumer position, per assigned partition.",
    ["partition"],
)
DISPATCHER_BATCH_SECONDS = Histogram(
    "llmsec_dispatcher_batch_seconds",
    "Wall time to sink, fan out and commit one batch.",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
)
SCORER_TASKS = Counter(
    "llmsec_scorer_tasks_total",
    "Scoring tasks by scorer and outcome.",
    ["scorer", "result"],  # ok | duplicate | not_applicable | retry | dead_letter
)
SCORER_DURATION = Histogram(
    "llmsec_scorer_duration_seconds",
    "Time spent inside Scorer.score().",
    ["scorer"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
SCORER_SCORE = Histogram(
    "llmsec_scorer_score",
    "Distribution of score values.",
    ["scorer"],
    buckets=(0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0),
)
SESSION_STATE = Counter(
    "llmsec_session_state_total",
    "Session state observed after each scored turn.",
    ["tenant", "state"],
)


def start_admin_server(port: int, ready: Callable[[], bool]) -> ThreadingHTTPServer:
    """Serve /healthz, /readyz and /metrics on a daemon thread.

    prometheus_client's own server answers every path with metrics, which
    would make `/readyz` always 200; the contract wants real readiness, so we
    route ourselves.
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/metrics":
                self._send(200, generate_latest(), CONTENT_TYPE_LATEST)
            elif path == "/healthz":
                self._send(200, b"ok\n")
            elif path == "/readyz":
                ok = _safe(ready)
                self._send(200 if ok else 503, b"ready\n" if ok else b"not ready\n")
            else:
                self._send(404, b"not found\n")

        def _send(self, code: int, body: bytes, ctype: str = "text/plain") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            """Scrapes every few seconds would drown the application log."""

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, name="admin-http", daemon=True).start()
    return server


def _safe(check: Callable[[], bool]) -> bool:
    try:
        return bool(check())
    except Exception:
        return False
