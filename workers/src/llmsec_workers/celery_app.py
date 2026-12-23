"""Celery application for the scorer workers.

Run with the *threads* pool (set below; `--pool` on the command line is not
needed). Reasons, in order of weight:

* Memory. Three transformer models are ~0.5-1 GB resident. Prefork would
  load them in every child (or fork them, see next point); threads load each
  once per process and share it.
* Fork safety. Forking a process after torch has initialised its thread
  pools is undefined behaviour territory (deadlocks in OpenMP/Accelerate), so
  prefork would force lazy loading inside each child anyway.
* The GIL is not the bottleneck. Time is spent in torch kernels, ClickHouse,
  Redis and Qdrant I/O, all of which release the GIL.
* One process means one Prometheus registry: no multiprocess mode, and the
  group-commit `ScoreWriter` can batch rows across all in-flight tasks.

Scale-out is by running more worker processes/containers, not by a bigger
pool; `LLMSEC_TORCH_THREADS` x concurrency should not exceed the cores given.

Delivery: `acks_late` acknowledges a task only after it returns, so a worker
that dies mid-task leaves the message unacknowledged and Redis redelivers it
after `visibility_timeout`. `task_reject_on_worker_lost` covers the prefork
case (a killed child) should someone switch pools. Redelivery makes tasks
at-least-once, which is why every task is idempotent (see `tasks.py`).
"""

from __future__ import annotations

import os
from typing import Any

from celery import Celery
from celery.signals import worker_ready, worker_shutdown

from .config import get_settings

_s = get_settings()

app = Celery("llmsec", broker=_s.celery_broker_url, include=["llmsec_workers.tasks"])
app.conf.update(
    task_default_queue=_s.celery_queue,
    task_serializer="json",
    accept_content=["json"],
    # The worker configures logging itself (JSON, see logs.py). Celery must not
    # replace the root logger or redirect stdout/stderr into it.
    worker_hijack_root_logger=False,
    worker_redirect_stdouts=False,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    # Scores live in ClickHouse; a result backend would only store None.
    task_ignore_result=True,
    worker_pool="threads",
    # With acks_late, a prefetched task is invisible to other workers while
    # it waits behind a slow one. Take one message per free thread.
    worker_prefetch_multiplier=1,
    # Must exceed the slowest task plus its queueing; shorter values cause
    # duplicate execution of tasks that are merely slow.
    # How long a task that was delivered but never acknowledged (its worker was
    # killed) stays invisible before Redis hands it to another worker. This is
    # the recovery time after a hard scorer crash, so it is a setting.
    broker_transport_options={"visibility_timeout": int(os.environ.get("LLMSEC_VISIBILITY_TIMEOUT_S", "600"))},
    broker_connection_retry_on_startup=True,
)


@worker_ready.connect
def _on_ready(**_: Any) -> None:
    # LLMSEC_DEBUG_STACKS=<seconds>: dump every thread's stack to stderr on
    # that interval. For diagnosing a hung worker on a platform where you
    # cannot attach a debugger; off by default.
    import faulthandler
    import os
    import sys

    # The real stderr, not sys.stderr: faulthandler needs a file descriptor.
    if (every := int(os.environ.get("LLMSEC_DEBUG_STACKS", "0"))) > 0 and sys.__stderr__ is not None:
        faulthandler.dump_traceback_later(every, repeat=True, file=sys.__stderr__)
    from .logs import configure_logging
    from .metrics import start_admin_server
    from .tasks import get_runtime, warm_up
    from .telemetry import configure_tracing

    configure_logging(_s.log_level)
    configure_tracing("llmsec-scorer", _s.otlp_endpoint)
    runtime = get_runtime()
    if _s.preload_models:
        # Pay model load at start, not inside the first unlucky task.
        warm_up(runtime)
    start_admin_server(_s.scorer_admin_port, ready=lambda: bool(runtime.redis.ping()))


@worker_shutdown.connect
def _on_shutdown(**_: Any) -> None:
    from .tasks import close_runtime

    close_runtime()
