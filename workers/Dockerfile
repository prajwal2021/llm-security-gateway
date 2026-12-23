# One image, two roles, chosen by LLMSEC_ROLE (see entrypoint.sh):
#   LLMSEC_ROLE=dispatcher   Kafka consumer
#   LLMSEC_ROLE=scorer       Celery workers (default)
# An explicit command overrides the role, e.g. `python -m llmsec_workers.exemplars seed`.

FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
WORKDIR /app
RUN uv venv /opt/venv
ENV VIRTUAL_ENV=/opt/venv PATH=/opt/venv/bin:$PATH
# CPU-only torch first, from PyTorch's own index: the default PyPI wheel for
# linux/amd64 bundles CUDA libraries (~2 GB) that a CPU scorer never loads.
RUN uv pip install --no-cache --index-url https://download.pytorch.org/whl/cpu "torch>=2.4"
# Dependencies before source, so editing code does not invalidate this layer.
COPY pyproject.toml ./
RUN python -c "import tomllib,sys; print('\n'.join(tomllib.load(open('pyproject.toml','rb'))['project']['dependencies']))" > /tmp/requirements.txt \
    && uv pip install --no-cache -r /tmp/requirements.txt
COPY src ./src
RUN uv pip install --no-cache --no-deps .

FROM python:3.12-slim AS runtime
# No compilers, no uv, no pip cache: only the interpreter and the venv.
RUN useradd --system --uid 10001 --create-home llmsec \
    && mkdir -p /models /app/data && chown -R llmsec:llmsec /models /app
COPY --from=build /opt/venv /opt/venv
COPY --chown=llmsec:llmsec data/attack_exemplars.jsonl /app/data/attack_exemplars.jsonl
COPY --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HF_HOME=/models \
    TOKENIZERS_PARALLELISM=false \
    LLMSEC_EXEMPLARS_PATH=/app/data/attack_exemplars.jsonl
# Model weights are downloaded on first start into /models, which the
# deployment mounts as a volume so later containers reuse them. They are not
# baked in, to keep the image small and model upgrades independent of code
# releases. (No VOLUME instruction and no BuildKit cache mounts: some hosted
# builders, Railway among them, reject both.)
USER llmsec
WORKDIR /app
EXPOSE 9200 9201
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
