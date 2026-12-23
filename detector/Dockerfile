# Build:  docker build -t llmsec-detector detector/
# Run:    docker run -p 8000:8000 -v llmsec-models:/models llmsec-detector
#
# Model weights (~2.4 GB) are NOT baked into the image. They are downloaded on
# first start into /models, which deployments mount as a volume (there is no
# VOLUME instruction and no BuildKit cache mount here because some hosted
# builders, Railway among them, reject both): the image stays small and
# cacheable, weights survive image upgrades, and an air-gapped deployment can
# mount a pre-populated cache with HF_HUB_OFFLINE=1.

# ---- builder: resolve and install dependencies into a virtualenv ----------
FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /build

# Dependencies first, from the lockfile only, so this layer is rebuilt when
# the lockfile changes and not on every source edit. On Linux the lockfile
# pins torch to the CPU-only wheel index (see [tool.uv.sources] in
# pyproject.toml), so no CUDA libraries are installed.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --no-cache --frozen --no-dev --no-group eval --no-install-project

COPY src ./src
RUN uv sync --no-cache --frozen --no-dev --no-group eval --no-editable

# ---- runtime: virtualenv + nothing else ------------------------------------
FROM python:3.12-slim-bookworm AS runtime

# Fixed uid/gid so a mounted /models volume can be chowned to match.
RUN groupadd --gid 10001 detector \
 && useradd --uid 10001 --gid detector --no-create-home --shell /usr/sbin/nologin detector \
 && mkdir -p /models \
 && chown detector:detector /models

COPY --from=builder --chown=root:root /opt/venv /opt/venv

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HF_HOME=/models \
    HF_HUB_DISABLE_TELEMETRY=1 \
    # The tokenizers are called from a thread pool; their own fork-unsafe
    # parallelism only produces a warning there.
    TOKENIZERS_PARALLELISM=false \
    DETECTOR_HOST=0.0.0.0 \
    DETECTOR_PORT=8000

USER detector
WORKDIR /home/detector
EXPOSE 8000

# Liveness only. Readiness (/readyz) is the orchestrator's concern; the long
# start period covers a first start that has to download the weights.
HEALTHCHECK --interval=15s --timeout=3s --start-period=300s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"]

# Exec form: uvicorn is PID 1 and receives SIGTERM directly, so in-flight
# batches drain on shutdown.
ENTRYPOINT ["python", "-m", "llmsec_detector"]
