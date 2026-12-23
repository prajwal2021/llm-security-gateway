# One-off verifier, run inside the private network where Prometheus, Jaeger,
# ClickHouse and Qdrant are reachable without being exposed publicly.
# Build context: repository root. It prints its report and then idles, so the
# platform does not restart it in a loop; read the report from the logs.
FROM python:3.12-alpine
COPY scripts/verify_stack.py /verify_stack.py
CMD ["sh", "-c", "python3 -u /verify_stack.py; echo \"verifier exit status: $?\"; sleep infinity"]
