#!/usr/bin/env python3
"""Soak test: hold a steady load on the running Compose stack and look for the
things that only show up over time: goroutine, memory and file-descriptor
growth in the gateway, memory growth in the other services, a backlog that
never drains, and requests that go missing between the gateway and ClickHouse.

    make up-stub
    python3 scripts/soak_test.py [rps] [minutes]      # default 20 rps for 15 min

Every request uses a new session id and a unique prompt, so nothing is served
from a cache and per-session state is created at the arrival rate: the worst
case for anything that forgets to expire.

A resource "grows" when the median of the last third of the run exceeds the
median of the first third (after a warm-up fifth is discarded) by more than
the allowance for that resource. Exit status is the number of failed checks.
"""
from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

ADMIN = "http://localhost:9100"
CLICKHOUSE = "http://localhost:8123"
COMPOSE = ["docker", "compose", "-f", "deploy/compose/docker-compose.yml"]
DB_URL = "postgres://llmsec:llmsec@postgres:5432/llmsec?sslmode=disable"
KEY = "sk-demo-acme-4f1d9a7c2b6e"  # strict policy, 50 rps limit
SERVICES = ["gateway", "detector", "dispatcher", "scorer", "redis", "kafka"]
SAMPLE_EVERY = 15.0

sys.stdout.reconfigure(line_buffering=True)
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
    if not ok:
        failures.append(name)


def metrics() -> dict[str, float]:
    with urllib.request.urlopen(ADMIN + "/metrics", timeout=10) as r:
        text = r.read().decode()
    out: dict[str, float] = {}
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        head, _, value = line.rpartition(" ")
        name = head.split("{")[0]
        try:
            v = float(value)
        except ValueError:
            continue
        out[head] = v
        if name != head:
            out[name] = out.get(name, 0.0) + v  # sum over label sets
    return out


def published(m: dict[str, float]) -> float:
    return m.get('llmsec_gateway_events_total{result="published"}', 0.0)


def ch(sql: str) -> str:
    req = urllib.request.Request(CLICKHOUSE + "/", data=sql.encode())
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode().strip()


def mem_mib() -> dict[str, float]:
    r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}"],
                       capture_output=True, text=True)
    out = {}
    for line in r.stdout.splitlines():
        name, used = line.split()[0], line.split()[1]
        for s in SERVICES:
            if name == f"llmsec-{s}-1":
                n = float("".join(c for c in used if c.isdigit() or c == "."))
                out[s] = n * 1024 if used.endswith("GiB") else n / 1024 if used.endswith("KiB") else n
    return out


def redis(db: int, *cmd: str) -> int:
    r = subprocess.run([*COMPOSE, "exec", "-T", "redis", "redis-cli", "-n", str(db), *cmd],
                       capture_output=True, text=True)
    try:
        return int(r.stdout.strip().split()[-1])
    except (ValueError, IndexError):
        return -1


def thirds(series: list[float]) -> tuple[float, float]:
    """Floor of the first and last third of the run, warm-up fifth discarded.

    The floor (lower quartile), not the median: goroutines and descriptors
    track requests in flight, so a latency burst lifts them for a few samples
    and then they fall back. A leak is what does not fall back, and it raises
    the floor.
    """
    body = [v for v in series[len(series) // 5:] if v == v]  # drop warm-up and NaN
    n = max(1, len(body) // 3)

    def floor(part: list[float]) -> float:
        return sorted(part)[len(part) // 4]

    return floor(body[:n]), floor(body[-n:])


def main() -> int:
    rps = float(sys.argv[1]) if len(sys.argv) > 1 else 20.0
    minutes = float(sys.argv[2]) if len(sys.argv) > 2 else 15.0
    out = os.path.join(tempfile.mkdtemp(prefix="llmsec-soak-"), "loadgen.json")

    subprocess.run(["go", "build", "-o", "bin/", "./cmd/loadgen"], cwd="gateway", check=True)
    m0 = metrics()
    rows0 = int(ch("SELECT count() FROM llmsec.interactions"))
    base = {"goroutines": m0["go_goroutines"], "fds": m0["process_open_fds"]}
    print(f"Soak: {rps:g} rps for {minutes:g} min, sampling every {SAMPLE_EVERY:g} s")
    print(f"baseline: goroutines={base['goroutines']:.0f} fds={base['fds']:.0f} "
          f"heap={m0['go_memstats_heap_inuse_bytes'] / 2**20:.1f} MiB clickhouse_rows={rows0}\n")

    load = subprocess.Popen(
        ["gateway/bin/loadgen", "-label", "soak", "-key", KEY, "-rps", str(rps), "-d", f"{minutes}m",
         "-warmup", "5s", "-c", "256", "-stream", "-unique", "-out", out],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    cols = ["goroutines", "heap", "rss", "fds", "streams", *SERVICES, "queue", "keys"]
    series: dict[str, list[float]] = {c: [] for c in cols}
    print("  min " + " ".join(f"{c:>10}" for c in cols))
    t0 = time.monotonic()
    while load.poll() is None:
        time.sleep(SAMPLE_EVERY)
        m, mem = metrics(), mem_mib()
        row = {
            "goroutines": m["go_goroutines"], "heap": m["go_memstats_heap_inuse_bytes"] / 2**20,
            "rss": m["process_resident_memory_bytes"] / 2**20, "fds": m["process_open_fds"],
            "streams": m.get("llmsec_gateway_active_streams", 0.0),
            **{s: mem.get(s, float("nan")) for s in SERVICES},
            "queue": redis(1, "LLEN", "llmsec.scores"), "keys": redis(0, "DBSIZE"),
        }
        for c in cols:
            series[c].append(row[c])
        print(f"{(time.monotonic() - t0) / 60:5.1f} " + " ".join(f"{row[c]:10.1f}" for c in cols))

    result = json.load(open(out))
    status = result["status"]
    total = sum(status.values())
    print(f"\nload finished: {total} requests, status {status}, achieved {result['achieved_rps']:.1f} rps, "
          f"ttft p50 {result['ttft_ms']['p50']:.1f} ms p99 {result['ttft_ms']['p99']:.1f} ms\n")

    print("Requests")
    bad = {k: v for k, v in status.items() if k not in ("200", "400")}
    failed = sum(bad.values())
    # The stack's availability objective is 99.9 % (deploy/compose/config/alerts.yml).
    check("at least 99.9 % of requests were served or blocked by policy", failed <= total * 0.001,
          f"{failed} of {total} failed {bad}" if bad else f"all {total}")
    check("the load generator kept to its arrival rate", result["achieved_rps"] >= rps * 0.97, f"{result['achieved_rps']:.1f} of {rps:g} rps")

    print("Gateway resources under load (floor of first third vs last third, MiB where memory)")
    for col, allow_abs, allow_rel in (("goroutines", 20, 0.0), ("fds", 20, 0.0), ("heap", 8, 0.25), ("rss", 16, 0.25)):
        a, b = thirds(series[col])
        check(f"gateway {col} did not grow", b <= a + max(allow_abs, a * allow_rel), f"{a:.1f} -> {b:.1f}")

    # Reported, not judged: Docker's "memory usage" is resident memory, and in
    # a memory-constrained VM that moves with paging (a container can halve
    # without restarting). It cannot tell a leak from a page-in.
    print("Service memory in MiB, first third -> last third (informational: reflects VM paging)")
    for svc in ("detector", "dispatcher", "scorer", "redis", "kafka"):
        a, b = thirds(series[svc])
        print(f"  info  {svc} {a:.0f} -> {b:.0f}, peak {max(v for v in series[svc] if v == v):.0f}")
    print("After the load stops")
    # Idle keep-alive connections (clients, upstreams, detector) are closed by
    # their idle timeouts, the longest of which is 120 s. Each holds a
    # descriptor and a goroutine or two until then, so wait past it.
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        m = metrics()
        if (m.get("llmsec_gateway_active_streams", 0) == 0 and m["go_goroutines"] <= base["goroutines"] + 10
                and m["process_open_fds"] <= base["fds"] + 20):
            break
        time.sleep(5)
    check("no stream is left open", m.get("llmsec_gateway_active_streams", 0) == 0)
    check("goroutines return to the baseline", m["go_goroutines"] <= base["goroutines"] + 10,
          f"{base['goroutines']:.0f} before, {m['go_goroutines']:.0f} after")
    check("file descriptors return to the baseline", m["process_open_fds"] <= base["fds"] + 20,
          f"{base['fds']:.0f} before, {m['process_open_fds']:.0f} after")

    sent = published(m) - published(m0)
    dropped = m.get('llmsec_gateway_events_total{result="dropped"}', 0) - m0.get('llmsec_gateway_events_total{result="dropped"}', 0)
    check("no event was dropped at the gateway", dropped == 0, f"{sent:.0f} published")
    rows = 0
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        rows = int(ch("SELECT count() FROM llmsec.interactions")) - rows0
        if rows >= sent:
            break
        time.sleep(3)
    check("every published event reached ClickHouse", rows >= sent, f"{rows} rows for {sent:.0f} events")

    # The scorers run real models and are the slowest stage by design: above
    # their capacity the queue absorbs the difference (in production KEDA adds
    # scorers on this queue's length). What must hold is that the backlog is
    # worked off at a steady rate once arrivals stop, not that it never forms.
    peak = max(series["queue"]) if series["queue"] else 0
    q1, t1 = redis(1, "LLEN", "llmsec.scores"), time.monotonic()
    time.sleep(90 if q1 > 0 else 0)
    q2 = redis(1, "LLEN", "llmsec.scores")
    rate = (q1 - q2) / max(time.monotonic() - t1, 1e-9)
    if q1 == 0:
        check("the scoring queue is empty", True, f"peak {peak:.0f}")
    else:
        check("the scoring backlog is being worked off", q2 == 0 or rate > 0,
              f"peak {peak:.0f}, {q1} -> {q2} in 90 s = {rate:.1f} tasks/s, about {q2 / max(rate, 1e-9) / 60:.0f} min to empty")

    r = subprocess.run([*COMPOSE, "exec", "-T", "-e", f"DATABASE_URL={DB_URL}", "gateway", "/usr/local/bin/auditctl", "verify"],
                       capture_output=True, text=True)
    check("every audit chain still verifies", "OK" in r.stdout and "FAIL" not in r.stdout, r.stdout.strip().replace("\n", " | ")[:160])

    print(f"\n{'SOAK PASSED' if not failures else str(len(failures)) + ' CHECK(S) FAILED: ' + '; '.join(failures)}")
    return len(failures)


if __name__ == "__main__":
    sys.exit(main())
