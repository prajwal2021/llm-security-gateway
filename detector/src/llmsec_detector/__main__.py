"""`python -m llmsec_detector` starts the service."""

from __future__ import annotations

import uvicorn

from .app import create_app
from .config import Settings


def main() -> None:
    settings = Settings.from_env()
    # One process, one event loop: each uvicorn worker would load its own copy
    # of both models (~2.5 GB) and its own batcher, splitting traffic into
    # smaller batches. Scale with replicas behind the gateway instead.
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_config=None,
        access_log=False,
        timeout_keep_alive=30,
    )


if __name__ == "__main__":
    main()
