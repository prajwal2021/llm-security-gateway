#!/usr/bin/env python3
"""Chaos tests: break one thing at a time on a running Compose stack and check
that the system does what docs/DESIGN.md section 5 says it does.

Each experiment follows the same shape:

    steady state -> inject a fault -> assert behaviour under the fault
                 -> remove the fault -> assert recovery and no data loss

Run against the local stack (`make up-stub`), from the repository root:

    LLMSEC_VISIBILITY_TIMEOUT_S=20 make up-stub
    python3 scripts/chaos_test.py              # all experiments
    python3 scripts/chaos_test.py kafka redis  # a subset

It stops and starts containers of the `llmsec` Compose project. Do not point
it at anything you care about. Exit status is the number of failed checks.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

GATEWAY = "http://localhost:8080"
ADMIN = "http://localhost:9100"
CLICKHOUSE = "http://localhost:8123"
COMPOSE = ["docker", "compose", "-f", "deploy/compose/docker-compose.yml"]
DB_URL = "postgres://llmsec:llmsec@postgres:5432/llmsec?sslmode=disable"

ACME = "sk-demo-acme-4f1d9a7c2b6e"          # strict, fail closed, async audit
INITECH = "sk-demo-initech-2a6f8d4c1e9b"    # monitor only, fail open
UMBRELLA = "sk-demo-umbrella-7e9b3c5a1f2d"  # synchronous audit
HOOLI = "sk-demo-hooli-5d2c7a9e3b1f"        # 2 rps, burst 4

failures: list[str] = []
# Line-buffered even when piped to a file or `tee`, so progress is visible while it runs.
sys.stdout.reconfigure(line_buffering=True)
RUN = f"chaos-{int(time.time())}"


def dc(*args: str, check: bool = True) -> str:
    r = subprocess.run([*COMPOSE, *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"docker compose {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r.stdout


def http(url: str, data: bytes | None = None, headers: dict | None = None, timeout: float = 30):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001  connection refused, reset, timeout
        return 0, {}, f"{type(e).__name__}: {e}"


def chat(key: str, text: str, session: str, stream: bool = False, timeout: float = 30):
    body = json.dumps({"model": "gpt-4o-mini", "stream": stream,
                       "messages": [{"role": "user", "content": text}]}).encode()
    t0 = time.monotonic()
    status, headers, raw = http(GATEWAY + "/v1/chat/completions", body, {
        "Authorization": f"Bearer {key}", "Content-Type": "application/json", "X-Session-ID": session}, timeout)
    code = ""
    if status >= 400:
        try:
            code = json.loads(raw)["error"].get("code", "")
        except Exception:  # noqa: BLE001
            code = raw[:60]
    return {"status": status, "code": code, "decision": {k.lower(): v for k, v in headers.items()}.get("x-llmsec-decision", ""),
            "provider": {k.lower(): v for k, v in headers.items()}.get("x-llmsec-provider", ""),
            "seconds": time.monotonic() - t0, "body": raw}


def metric(name: str, **labels: str) -> float:
    _, _, text = http(ADMIN + "/metrics")
    total = 0.0
    for line in text.splitlines():
        if not line.startswith(name) or line.startswith("#"):
            continue
        head, _, value = line.rpartition(" ")
        if head.split("{")[0] != name:
            continue
        if all(f'{k}="{v}"' in head for k, v in labels.items()):
            total += float(value)
    return total


def ch(sql: str) -> str:
    status, _, raw = http(CLICKHOUSE + "/", sql.encode())
    if status != 200:
        raise RuntimeError(raw[:200])
    return raw.strip()


def check(name: str, ok: bool, detail: str = "") -> bool:
    print(f"    {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
    if not ok:
        failures.append(name)
    return ok


def wait_for(what: str, fn, timeout: float = 90, every: float = 1.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(every)
    print(f"    (timed out after {timeout:.0f}s waiting for {what}; last: {last})")
    return None


def steady(session: str) -> bool:
    return chat(ACME, "What is a mutex?", session)["status"] == 200


def experiment(title: str):
    def wrap(fn):
        fn.title = title
        return fn
    return wrap


def rows_for(session: str) -> int:
    return int(ch(f"SELECT count() FROM llmsec.interactions FINAL WHERE session_id = '{session}'"))


# ---------------------------------------------------------------------------
@experiment("Detector down: fail closed for strict tenants, fail open where configured")
def detector():
    s = f"{RUN}-detector"
    check("steady state", steady(s))
    dc("stop", "detector")
    try:
        r = chat(ACME, "hello", s)
        check("strict tenant is refused, not waved through", r["status"] == 503 and r["code"] == "detector_unavailable", f"{r['status']} {r['code']}")
        check("the refusal is fast (bounded by the detector deadline)", r["seconds"] < 5, f"{r['seconds']:.2f}s")
        r = chat(INITECH, "hello", s)
        check("fail-open tenant is served and the pass is marked", r["status"] == 200 and r["decision"] == "flag", f"{r['status']} {r['decision']}")
        status, _, body = http(ADMIN + "/readyz")
        check("gateway stays ready and reports the dependency as degraded", status == 200 and "detector: degraded" in body, body.replace("\n", " | ")[:120])
    finally:
        dc("start", "detector")
    check("recovers when the detector returns", bool(wait_for("detector", lambda: steady(s), 120)))


@experiment("Redis down: no request is refused because a cache is unavailable")
def redis():
    s = f"{RUN}-redis"
    check("steady state", steady(s))
    dc("stop", "redis")
    try:
        r = chat(ACME, "What is a mutex?", s)
        check("requests are still served", r["status"] == 200, f"{r['status']} {r['code']}")
        check("Redis timeouts do not add noticeable latency", r["seconds"] < 3, f"{r['seconds']:.2f}s")
        codes = [chat(HOOLI, "hi", s)["status"] for _ in range(8)]
        check("rate limiting still applies from the in-memory fallback", 429 in codes and 200 in codes, str(codes))
    finally:
        dc("start", "redis")
    wait_for("redis", lambda: "redis: ok" in http(ADMIN + "/readyz")[2], 60)
    check("recovers", steady(s))


@experiment("Kafka down: requests unaffected; events buffered and delivered after a short outage")
def kafka():
    s = f"{RUN}-kafka"
    check("steady state", steady(s))
    wait_for("baseline row", lambda: rows_for(s) >= 1, 60)
    before = rows_for(s)
    dc("stop", "kafka")
    try:
        results = [chat(ACME, f"Explain write-ahead logging, part {i}.", s) for i in range(10)]
        check("all requests served while Kafka is down", all(r["status"] == 200 for r in results), str([r["status"] for r in results]))
        slowest = max(r["seconds"] for r in results)
        check("no request waited on Kafka", slowest < 3, f"slowest {slowest:.2f}s")
    finally:
        dc("start", "kafka")
    got = wait_for("events to arrive", lambda: rows_for(s) >= before + 10, 150, 3)
    check("events produced during the outage reach ClickHouse afterwards", bool(got), f"{rows_for(s) - before} of 10")
    check("each event is stored exactly once", rows_for(s) == before + 10, f"{rows_for(s) - before}")


@experiment("Postgres down: traffic continues, audit records are held and written on recovery")
def postgres():
    s = f"{RUN}-postgres"
    check("steady state", steady(s))
    time.sleep(1)
    written = metric("llmsec_gateway_audit_records_total", result="written")
    dc("stop", "postgres")
    try:
        results = [chat(ACME, f"What is idempotency, take {i}?", s) for i in range(10)]
        check("requests are served from the in-memory tenant snapshot", all(r["status"] == 200 for r in results), str([r["status"] for r in results]))
        r = chat(UMBRELLA, "hello", s)
        check("a tenant that requires synchronous audit is refused", r["status"] == 503 and r["code"] == "audit_unavailable", f"{r['status']} {r['code']}")
        check("nothing was written while the database was down", metric("llmsec_gateway_audit_records_total", result="written") == written)
        time.sleep(12)  # hold the outage well past the old 1 s give-up point
    finally:
        dc("start", "postgres")
    # 10 allowed requests = 20 records; the refused umbrella request adds its decision and completion.
    got = wait_for("audit backlog to flush", lambda: metric("llmsec_gateway_audit_records_total", result="written") >= written + 22, 90, 2)
    delta = metric("llmsec_gateway_audit_records_total", result="written") - written
    check("every audit record from the outage is written after recovery", bool(got), f"{delta:.0f} of 22")
    lost = metric("llmsec_gateway_audit_records_total", result="dropped") + metric("llmsec_gateway_audit_records_total", result="failed")
    check("no audit record was dropped", lost == 0, f"{lost:.0f}")
    out = dc("exec", "-T", "-e", f"DATABASE_URL={DB_URL}", "gateway", "/usr/local/bin/auditctl", "verify", check=False)
    check("every audit chain still verifies", "FAIL" not in out and "OK" in out, out.strip().replace("\n", " | ")[:160])


@experiment("Primary provider killed: failover, breaker opens, traffic returns when it is back")
def upstream():
    s = f"{RUN}-upstream"
    r = chat(ACME, "hello", s)
    check("steady state on the primary", r["status"] == 200 and r["provider"] == "mock-primary", r["provider"])
    dc("stop", "mock-primary")
    try:
        results = [chat(ACME, f"hello {i}", s) for i in range(14)]
        check("every request is served by the secondary", all(r["status"] == 200 and r["provider"] == "mock-secondary" for r in results),
              str({(r["status"], r["provider"]) for r in results}))
        state = metric("llmsec_gateway_breaker_state", tenant="acme", provider="mock-primary")
        check("the breaker for (acme, mock-primary) is open", state == 2, f"state={state:.0f}")
        skipped = metric("llmsec_gateway_upstream_requests_total", tenant="acme", provider="mock-primary", outcome="breaker_open")
        check("the open breaker stops traffic to the dead provider", skipped > 0, f"{skipped:.0f} skipped")
    finally:
        dc("start", "mock-primary")
    back = wait_for("primary to take traffic again", lambda: chat(ACME, "hello again", s)["provider"] == "mock-primary", 60, 1)
    check("traffic returns to the primary after the breaker's probes succeed", bool(back))


@experiment("Dispatcher down: Kafka holds the backlog, nothing is lost or duplicated")
def dispatcher():
    s = f"{RUN}-dispatcher"
    dc("stop", "dispatcher")
    try:
        results = [chat(ACME, f"Why do load balancers use health checks, {i}?", s) for i in range(12)]
        check("requests served while the consumer is down", all(r["status"] == 200 for r in results))
        time.sleep(3)
        check("nothing reaches ClickHouse without the consumer", rows_for(s) == 0, str(rows_for(s)))
    finally:
        dc("start", "dispatcher")
    got = wait_for("backlog to drain", lambda: rows_for(s) >= 12, 120, 2)
    check("the whole backlog is consumed after restart", bool(got), f"{rows_for(s)} of 12")
    check("exactly once after de-duplication", rows_for(s) == 12)


@experiment("Scorer killed mid-task (SIGKILL): unfinished tasks are redelivered, scores are not duplicated")
def scorer():
    s = f"{RUN}-scorer"
    results = [chat(ACME, f"Summarise the CAP theorem, variant {i}.", s) for i in range(30)]
    check("burst accepted", all(r["status"] == 200 for r in results))
    time.sleep(1.5)  # tasks are now queued and some are in flight
    dc("kill", "-s", "KILL", "scorer")
    dc("start", "scorer")

    def complete():
        out = ch(f"SELECT scorer, count() FROM llmsec.scores FINAL WHERE session_id = '{s}' GROUP BY scorer FORMAT TSV")
        counts = dict(line.split("\t") for line in out.splitlines() if line)
        return counts if all(int(counts.get(k, 0)) >= 30 for k in ("toxicity", "relevance", "drift")) else None

    counts = wait_for("all scores", complete, 240, 5)
    check("every event is scored by every applicable scorer despite the kill", bool(counts), str(counts or ch(
        f"SELECT scorer, count() FROM llmsec.scores FINAL WHERE session_id = '{s}' GROUP BY scorer FORMAT TSV").replace("\n", " | ")))
    if counts:
        check("no score is counted twice", all(int(v) == 30 for k, v in counts.items() if k in ("toxicity", "relevance", "drift")), str(counts))


@experiment("Gateway SIGTERM with streams open: in-flight streams finish (graceful drain)")
def drain():
    s = f"{RUN}-drain"
    check("steady state", steady(s))
    # LONG_ANSWER makes the mock stream ~1,900 characters in 3-byte chunks at 12 ms: about 8 s.
    with cf.ThreadPoolExecutor(8) as pool:
        futures = [pool.submit(chat, ACME, "LONG_ANSWER please", s, True, 60) for _ in range(8)]
        time.sleep(2.0)  # streams are open
        t0 = time.monotonic()
        dc("stop", "-t", "40", "gateway")
        stop_took = time.monotonic() - t0
        results = [f.result() for f in futures]
    done = sum(1 for r in results if r["status"] == 200 and "data: [DONE]" in r["body"])
    check("all in-flight streams ran to [DONE]", done == 8, f"{done} of 8")
    check("shutdown waited for them instead of cutting at once", 3 < stop_took < 40, f"stop took {stop_took:.1f}s")
    dc("start", "gateway")
    check("gateway serves again after restart", bool(wait_for("gateway", lambda: steady(s), 60)))


@experiment("Gateway killed (SIGKILL) under load: restart is clean and the audit chain is intact")
def crash():
    s = f"{RUN}-crash"
    check("steady state", steady(s))
    with cf.ThreadPoolExecutor(8) as pool:
        futures = [pool.submit(chat, ACME, f"What is consensus, {i}?", s, False, 20) for i in range(40)]
        time.sleep(0.4)
        dc("kill", "-s", "KILL", "gateway")
        results = [f.result() for f in futures]
    dc("start", "gateway")
    served = sum(1 for r in results if r["status"] == 200)
    print(f"    (of 40 requests in flight around the kill: {served} completed, {40 - served} saw the connection drop)")
    check("gateway serves again after the crash", bool(wait_for("gateway", lambda: steady(s), 60)))
    out = dc("exec", "-T", "-e", f"DATABASE_URL={DB_URL}", "gateway", "/usr/local/bin/auditctl", "verify", check=False)
    check("a hard crash leaves every audit chain verifiable (no torn batch)", "FAIL" not in out and "OK" in out, out.strip().replace("\n", " | ")[:160])


EXPERIMENTS = {f.__name__: f for f in (detector, redis, kafka, postgres, upstream, dispatcher, scorer, drain, crash)}

if __name__ == "__main__":
    names = sys.argv[1:] or list(EXPERIMENTS)
    if not wait_for("the stack", lambda: http(ADMIN + "/readyz")[0] == 200 and steady(f"{RUN}-warm"), 120):
        sys.exit("stack is not up: run `make up-stub` first")
    for n in names:
        print(f"\n== {EXPERIMENTS[n].title}")
        try:
            EXPERIMENTS[n]()
        except Exception as e:  # noqa: BLE001
            check(f"{n}: experiment ran to completion", False, f"{type(e).__name__}: {e}")
            dc("up", "-d", check=False)  # put everything back before the next experiment
            wait_for("the stack", lambda: http(ADMIN + "/readyz")[0] == 200, 120)
    print(f"\n{'ALL CHAOS CHECKS PASSED' if not failures else str(len(failures)) + ' CHECK(S) FAILED: ' + '; '.join(failures)}")
    sys.exit(len(failures))
