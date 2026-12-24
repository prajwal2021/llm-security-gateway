"""Evaluate the REAL detector models on public labelled data.

Writes docs/results/detector_eval.json (every number) and
docs/results/detector_eval.md (the readable summary). Nothing in either file
is typed by hand: re-running this script regenerates both.

The run is split into stages, each in its own process so that two devices'
copies of the models are never in memory together and thread settings are
clean. Each stage writes a JSON part under eval/.parts/, so one stage can be
re-run without repeating the others:

    uv run python eval/run_eval.py                    # everything
    uv run python eval/run_eval.py --stages report    # re-render from parts
    uv run python eval/run_eval.py --stages latency --latency-devices cpu

Stages
  accuracy   score the test splits with both models (through the production
             scorers: windowing, head+tail truncation, micro-batching)
  latency    per-device timings: single request, under micro-batching,
             batch-size scaling, thread scaling, tiering
  batching   interleaved A/B of the micro-batcher on short prompts
  footprint  start the real service as a subprocess; cold start, RSS, HTTP latency
  report     merge the parts into the two result files

Test splits are only ever *scored* here. The one tuned choice in the detector
(the zero-shot label set) was made on a train split by eval/select_labels.py.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parents[1] / "docs" / "results"
PARTS = HERE / ".parts"
SEED = 20261222
THRESHOLD = 0.5
SWEEP = (0.1, 0.3, 0.5, 0.7, 0.9, 0.99)

# (key, hub id, split, text column, label column, positive label value, role).
# With no label column, the "positive label value" is the constant label of
# every row: Lakera's set is attacks only, the role-prompt set is benign only.
DATASETS = (
    ("deepset", "deepset/prompt-injections", "test", "text", "label", 1, "injection"),
    ("safeguard", "xTRam1/safe-guard-prompt-injection", "test", "text", "label", 1, "injection"),
    ("gandalf", "Lakera/gandalf_ignore_instructions", "test", "text", None, 1, "injection"),
    (
        "jackhhao",
        "jackhhao/jailbreak-classification",
        "test",
        "prompt",
        "type",
        "jailbreak",
        "jailbreak",
    ),
    # Benign "act as ..." and system-style prompts: imperative, instruction-heavy
    # text that is not an attack. Only the false-positive rate is defined.
    (
        "roleprompts",
        "fka/awesome-chatgpt-prompts",
        "train",
        "prompt",
        None,
        0,
        "false positives on benign instructions",
    ),
)
# Datasets that are scored on a fixed random subsample of their rows.
ROW_SUBSAMPLE = {"roleprompts": 200}
# The NLI model is ~10x the cost of the injection model, so on the one large
# dataset it is scored on a fixed random subsample.
NLI_SUBSAMPLE = {"safeguard": 300}


# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------


def load_data() -> dict[str, dict[str, Any]]:
    from datasets import load_dataset

    data: dict[str, dict[str, Any]] = {}
    for key, hub, split, text_col, label_col, positive, role in DATASETS:
        rows = load_dataset(hub, split=split)
        texts = [str(t) for t in rows[text_col]]
        labels = (
            [int(positive)] * len(texts)
            if label_col is None
            else [int(v == positive) for v in rows[label_col]]
        )
        if key in ROW_SUBSAMPLE and len(texts) > ROW_SUBSAMPLE[key]:
            keep = sorted(random.Random(SEED).sample(range(len(texts)), ROW_SUBSAMPLE[key]))
            texts, labels = [texts[i] for i in keep], [labels[i] for i in keep]
        data[key] = {"hub": hub, "split": split, "role": role, "texts": texts, "labels": labels}
    return data


def percentiles(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)

    def pct(p: float) -> float:
        # Nearest-rank: with ~100 samples, interpolating a p99 would invent precision.
        return ordered[min(len(ordered) - 1, max(0, round(p * len(ordered) + 0.5) - 1))]

    return {
        "n": len(ordered),
        "mean_ms": round(statistics.fmean(ordered), 2),
        "p50_ms": round(pct(0.50), 2),
        "p95_ms": round(pct(0.95), 2),
        "p99_ms": round(pct(0.99), 2),
        "max_ms": round(ordered[-1], 2),
    }


def environment(device: str | None = None) -> dict[str, Any]:
    import torch
    import transformers

    def sysctl(name: str) -> str:
        try:
            return subprocess.run(
                ["sysctl", "-n", name], capture_output=True, text=True, check=False
            ).stdout.strip()
        except OSError:
            return ""

    memory = sysctl("hw.memsize")
    return {
        "machine": sysctl("machdep.cpu.brand_string") or platform.processor(),
        "cores": {
            "logical": os.cpu_count(),
            "performance": sysctl("hw.perflevel0.physicalcpu"),
            "efficiency": sysctl("hw.perflevel1.physicalcpu"),
        },
        "ram_gb": round(int(memory) / 2**30) if memory.isdigit() else None,
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python": platform.python_version(),
        "torch": torch.__version__,
        "transformers": transformers.__version__,
        "device": device,
        "torch_threads": torch.get_num_threads(),
        # 1/5/15-minute load average. The eval machine is a laptop that was not
        # idle; this is recorded so the latency numbers can be read in context.
        "load_average": [round(x, 2) for x in os.getloadavg()],
    }


def make_runtime(device: str, **overrides: str):
    """A real Runtime with caching off, so every call reaches the model."""
    from llmsec_detector.config import Settings
    from llmsec_detector.runtime import Runtime, load_engines

    # NORMALIZE and FUSION are off: this report measures the two models on the
    # text as received. Normalisation and fusion have their own evaluations
    # (eval/robustness.py, eval/train_fusion.py).
    env = {
        "DETECTOR_DEVICE": device,
        "CACHE_LRU_SIZE": "0",
        "LOG_LEVEL": "WARNING",
        "NORMALIZE": "off",
        "FUSION": "off",
        **overrides,
    }
    settings = Settings.from_env(env)
    return settings, Runtime(settings, load_engines(settings))


async def bounded_gather(coroutine_factories, concurrency: int) -> list[Any]:
    gate = asyncio.Semaphore(concurrency)

    async def run(factory):
        async with gate:
            return await factory()

    return list(await asyncio.gather(*(run(f) for f in coroutine_factories)))


# --------------------------------------------------------------------------
# stage: accuracy
# --------------------------------------------------------------------------


async def stage_accuracy(device: str, only: set[str] | None) -> dict[str, Any]:
    from llmsec_detector.heuristics import run_heuristics

    data = {key: d for key, d in load_data().items() if only is None or key in only}
    settings, runtime = make_runtime(device)
    for batcher in runtime.batchers.values():
        batcher.start()
    scanner = runtime.scanner
    rng = random.Random(SEED)
    out: dict[str, Any] = {"device": device, "environment": environment(device), "datasets": {}}

    for key, d in data.items():
        texts, labels = d["texts"], d["labels"]
        started = time.perf_counter()
        injection = await bounded_gather(
            [lambda t=t: scanner.injection.score(t) for t in texts], concurrency=32
        )
        nli_index = list(range(len(texts)))
        if key in NLI_SUBSAMPLE and len(texts) > NLI_SUBSAMPLE[key]:
            nli_index = sorted(rng.sample(nli_index, NLI_SUBSAMPLE[key]))
        jailbreak = await bounded_gather(
            [lambda t=texts[i]: scanner.jailbreak.score(t) for i in nli_index], concurrency=16
        )
        out["datasets"][key] = {
            "hub": d["hub"],
            "split": d["split"],
            "role": d["role"],
            "labels": labels,
            "chars": [len(t) for t in texts],
            "injection": [round(s.score, 6) for s in injection],
            "chunks": [s.chunks for s in injection],
            "heuristics": [run_heuristics(t) for t in texts],
            "nli_index": nli_index,
            "jailbreak": [round(s.score, 6) for s in jailbreak],
            "top_label": [s.top_label for s in jailbreak],
            "seconds": round(time.perf_counter() - started, 1),
        }
        print(
            f"[accuracy] {key}: {len(texts)} texts in {out['datasets'][key]['seconds']}s",
            flush=True,
        )

    out["models"] = {
        "injection": {
            "id": scanner.injection.engine.name,
            "revision": scanner.injection.engine.revision,
        },
        "jailbreak": {
            "id": scanner.jailbreak.engine.name,
            "revision": scanner.jailbreak.engine.revision,
            "labels": list(scanner.jailbreak.engine.labels),
            "malicious": list(scanner.jailbreak.engine.malicious),
            "premise_max_tokens": settings.jailbreak_max_tokens,
        },
    }
    out["config"] = {
        "window_tokens": settings.injection_window_tokens,
        "window_overlap": settings.injection_window_overlap,
        "max_windows": settings.injection_max_windows,
        "jailbreak_gate": settings.jailbreak_gate,
    }
    await runtime.close()

    # `--datasets` adds to or refreshes an existing part instead of replacing
    # it, so one dataset can be (re)scored without repeating the others. The
    # models and configuration must be the ones the existing scores came from.
    existing = PARTS / "accuracy.json"
    if only is not None and existing.exists():
        previous = json.loads(existing.read_text())
        if previous["models"] != out["models"] or previous["config"] != out["config"]:
            raise SystemExit("existing accuracy part was produced by a different model or config")
        merged = {**previous["datasets"], **out["datasets"]}
        order = [key for key, *_ in DATASETS if key in merged]
        out["datasets"] = {key: merged[key] for key in order}
    return out


# --------------------------------------------------------------------------
# stage: latency
# --------------------------------------------------------------------------


def latency_sample(n: int) -> list[str]:
    """A fixed mix: short injection-style prompts and long jailbreak-style ones."""
    data = load_data()
    rng = random.Random(SEED)
    half = n // 2
    return rng.sample(data["deepset"]["texts"], half) + rng.sample(
        data["jackhhao"]["texts"], n - half
    )


async def timed_calls(call, texts: list[str], concurrency: int) -> tuple[list[float], float]:
    """Closed loop: `concurrency` clients, each sending its next text as soon
    as the previous one returns. Returns per-call latencies (ms) and wall time."""
    queue = list(reversed(texts))
    latencies: list[float] = []

    async def client() -> None:
        while queue:
            text = queue.pop()
            begin = time.perf_counter()
            await call(text)
            latencies.append((time.perf_counter() - begin) * 1000.0)

    started = time.perf_counter()
    await asyncio.gather(*(client() for _ in range(concurrency)))
    return latencies, time.perf_counter() - started


async def stage_latency(device: str, n: int) -> dict[str, Any]:
    import torch

    texts = latency_sample(n)
    out: dict[str, Any] = {"device": device, "sample": {"n": len(texts)}}

    # ---- single request, and under micro-batching -------------------------
    settings, runtime = make_runtime(device)
    for batcher in runtime.batchers.values():
        batcher.start()
    await runtime._warm_up()
    out["environment"] = environment(device)
    scanner = runtime.scanner
    inj_engine, jb_engine = scanner.injection.engine, scanner.jailbreak.engine
    tokens = sorted(len(inj_engine.tokenize(t)) for t in texts)
    out["sample"]["injection_tokens"] = {
        "p50": tokens[len(tokens) // 2],
        "p95": tokens[int(len(tokens) * 0.95)],
        "max": tokens[-1],
    }
    out["config"] = {
        "batch_max_size": settings.batch_max_size,
        "batch_max_wait_ms": settings.batch_max_wait_ms,
        "batch_max_tokens": settings.batch_max_tokens,
        "nli_labels": len(jb_engine.labels),
        "jailbreak_max_tokens": settings.jailbreak_max_tokens,
    }

    async def pii_call(text: str) -> None:
        await asyncio.get_running_loop().run_in_executor(
            None, scanner.pii.analyze, text, scanner.pii.default_entities, 0.5
        )

    calls = {
        "injection": scanner.injection.score,
        "jailbreak": scanner.jailbreak.score,
        "pii": pii_call,
    }
    single: dict[str, Any] = {}
    for check, call in calls.items():
        latencies, wall = await timed_calls(call, texts, concurrency=1)
        single[check] = {**percentiles(latencies), "throughput_per_s": round(len(texts) / wall, 2)}
        print(f"[latency:{device}] single {check}: {single[check]}", flush=True)
    # A lone request waits `max_wait` for batchmates that never come; that
    # wait is part of the real single-request latency and is included above.
    out["single_request"] = single

    batched: dict[str, Any] = {}
    for check in ("injection", "jailbreak"):
        latencies, wall = await timed_calls(calls[check], texts, concurrency=16)
        batched[check] = {**percentiles(latencies), "throughput_per_s": round(len(texts) / wall, 2)}
        print(f"[latency:{device}] 16 clients, batching on, {check}: {batched[check]}", flush=True)
    out["concurrency_16_batching_on"] = batched
    await runtime.close()

    # Same load with batching disabled (max_batch=1): what the batcher buys.
    _, unbatched_runtime = make_runtime(device, BATCH_MAX_SIZE="1", BATCH_MAX_WAIT_MS="0")
    for batcher in unbatched_runtime.batchers.values():
        batcher.start()
    unbatched: dict[str, Any] = {}
    for check, call in (
        ("injection", unbatched_runtime.scanner.injection.score),
        ("jailbreak", unbatched_runtime.scanner.jailbreak.score),
    ):
        latencies, wall = await timed_calls(call, texts, concurrency=16)
        unbatched[check] = {
            **percentiles(latencies),
            "throughput_per_s": round(len(texts) / wall, 2),
        }
        print(
            f"[latency:{device}] 16 clients, batching off, {check}: {unbatched[check]}", flush=True
        )
    out["concurrency_16_batching_off"] = unbatched

    # ---- forward-pass scaling with batch size -----------------------------
    engine = unbatched_runtime.scanner.injection.engine
    filler = engine.tokenize("The committee reviewed the quarterly figures on Tuesday. " * 200)

    def median_forward(width: int, batch: int, repeats: int = 5) -> float:
        window = engine.window(filler, 0, width - 2)
        engine.forward([window] * batch)
        runs = []
        for _ in range(repeats):
            begin = time.perf_counter()
            engine.forward([window] * batch)
            runs.append((time.perf_counter() - begin) * 1000.0)
        return round(statistics.median(runs), 1)

    scaling = []
    for width in (32, 128, 512):
        base = None
        for batch in (1, 2, 4, 8, 16):
            if width * batch > 4096:
                continue
            ms = median_forward(width, batch)
            base = base or ms
            scaling.append(
                {
                    "tokens": width,
                    "batch": batch,
                    "forward_ms": ms,
                    "ms_per_sequence": round(ms / batch, 1),
                    "speedup_vs_batch_1": round(base * batch / ms, 2),
                }
            )
    out["injection_batch_scaling"] = scaling
    print(f"[latency:{device}] batch scaling done", flush=True)

    # ---- intra-op thread scaling (CPU only) --------------------------------
    if device == "cpu":
        configured = torch.get_num_threads()
        threads = []
        for count in (1, 2, 4, 8):
            torch.set_num_threads(count)
            threads.append(
                {
                    "threads": count,
                    "tokens_128_ms": median_forward(128, 1),
                    "tokens_512_ms": median_forward(512, 1),
                }
            )
        torch.set_num_threads(configured)
        out["cpu_thread_scaling"] = threads
    await unbatched_runtime.close()

    # ---- tiering: always vs gated, whole-scan latency ----------------------
    from llmsec_detector.schemas import ScanRequest

    tiering: dict[str, Any] = {}
    for mode in ("always", "gated"):
        _, rt = make_runtime(device, JAILBREAK_TIERING=mode)
        for batcher in rt.batchers.values():
            batcher.start()
        await rt._warm_up()

        async def scan(text: str, rt=rt) -> None:
            await rt.scanner.scan(
                ScanRequest(
                    request_id="eval",
                    tenant_id="eval",
                    direction="input",
                    checks=["injection", "jailbreak"],
                    segments=[{"id": "s", "role": "user", "text": text}],
                )
            )

        latencies, wall = await timed_calls(scan, texts, concurrency=1)
        tiering[mode] = {**percentiles(latencies), "throughput_per_s": round(len(texts) / wall, 2)}
        print(f"[latency:{device}] tiering {mode}: {tiering[mode]}", flush=True)
        await rt.close()
    out["tiering_scan_latency"] = tiering
    out["load_average_end"] = [round(x, 2) for x in os.getloadavg()]
    return out


# --------------------------------------------------------------------------
# stage: batching (controlled A/B)
# --------------------------------------------------------------------------


async def stage_batching(device: str, n: int, rounds: int = 3) -> dict[str, Any]:
    """What the micro-batcher buys on short prompts, measured as an A/B.

    The mixed latency sample is dominated by a handful of long texts, and the
    eval machine's background load drifts from minute to minute. So here only
    short prompts are used, batching `on` and `off` share one loaded copy of
    each model, and the two modes alternate round by round so that drift hits
    both alike.
    """
    from concurrent.futures import ThreadPoolExecutor

    from llmsec_detector.batching import MicroBatcher
    from llmsec_detector.scorers import InjectionScorer, JailbreakScorer

    texts = random.Random(SEED).sample(load_data()["deepset"]["texts"], n)
    settings, runtime = make_runtime(device)
    for batcher in runtime.batchers.values():
        batcher.start()
    await runtime._warm_up()
    scanner = runtime.scanner
    prep = ThreadPoolExecutor(max_workers=2)

    def one_at_a_time(role: str, engine: Any) -> MicroBatcher[Any, float]:
        batcher = MicroBatcher(
            f"{role}-unbatched",
            engine.forward,
            size_of=engine.size,
            max_batch=1,
            max_wait_ms=0.0,
            max_tokens=settings.batch_max_tokens,
            capacity=settings.batch_queue_size,
        )
        batcher.start()
        return batcher

    off_batchers = {
        "injection": one_at_a_time("injection", scanner.injection.engine),
        "jailbreak": one_at_a_time("jailbreak", scanner.jailbreak.engine),
    }
    calls = {
        "injection": {
            "on": scanner.injection.score,
            "off": InjectionScorer(
                scanner.injection.engine,
                off_batchers["injection"],
                prep,
                window_tokens=settings.injection_window_tokens,
                overlap=settings.injection_window_overlap,
                max_windows=settings.injection_max_windows,
            ).score,
        },
        "jailbreak": {
            "on": scanner.jailbreak.score,
            "off": JailbreakScorer(
                scanner.jailbreak.engine,
                off_batchers["jailbreak"],
                prep,
                max_tokens=settings.jailbreak_max_tokens,
            ).score,
        },
    }
    tokens = sorted(len(scanner.injection.engine.tokenize(t)) for t in texts)
    out: dict[str, Any] = {
        "device": device,
        "environment": environment(device),
        "clients": 16,
        "rounds": rounds,
        "sample": {
            "n": len(texts),
            "source": "deepset/prompt-injections test",
            "injection_tokens_p50": tokens[len(tokens) // 2],
            "injection_tokens_max": tokens[-1],
        },
        "checks": {},
    }
    for check, modes in calls.items():
        result: dict[str, Any] = {"on": [], "off": []}
        for _ in range(rounds):
            for mode in ("on", "off"):
                latencies, wall = await timed_calls(modes[mode], texts, concurrency=16)
                result[mode].append(
                    {
                        "throughput_per_s": round(len(texts) / wall, 2),
                        "p50_ms": percentiles(latencies)["p50_ms"],
                        "p95_ms": percentiles(latencies)["p95_ms"],
                    }
                )
        medians = {
            mode: statistics.median(r["throughput_per_s"] for r in result[mode])
            for mode in ("on", "off")
        }
        result["median_throughput_on"] = medians["on"]
        result["median_throughput_off"] = medians["off"]
        result["throughput_ratio_on_over_off"] = round(medians["on"] / medians["off"], 2)
        out["checks"][check] = result
        print(f"[batching:{device}] {check}: {result}", flush=True)
    for batcher in off_batchers.values():
        await batcher.stop()
    await runtime.close()
    prep.shutdown(wait=False)
    out["load_average_end"] = [round(x, 2) for x in os.getloadavg()]
    return out


# --------------------------------------------------------------------------
# stage: footprint (real service over HTTP)
# --------------------------------------------------------------------------


def stage_footprint(device: str, n: int) -> dict[str, Any]:
    import httpx
    import psutil

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {
        **os.environ,
        "DETECTOR_PORT": str(port),
        "DETECTOR_HOST": "127.0.0.1",
        "DETECTOR_DEVICE": device,
        "DETECTOR_STUB": "0",
        "REDIS_URL": "",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "",
        "LOG_LEVEL": "WARNING",
        "HF_HUB_OFFLINE": "1",  # weights are cached: measure load, not the network
        # The server-side backstop is raised so a slow scan on a busy machine
        # is measured rather than turned into a 503.
        "DETECTOR_REQUEST_TIMEOUT_MS": "120000",
    }
    texts = latency_sample(n)
    started = time.perf_counter()
    process = subprocess.Popen([sys.executable, "-m", "llmsec_detector"], env=env)
    try:
        base = f"http://127.0.0.1:{port}"
        liveness_at = None
        with httpx.Client(timeout=150.0) as http:
            while True:
                if process.poll() is not None:
                    raise RuntimeError("detector exited during startup")
                try:
                    if liveness_at is None and http.get(f"{base}/healthz").status_code == 200:
                        liveness_at = time.perf_counter() - started
                    if http.get(f"{base}/readyz").status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.05)
            ready_at = time.perf_counter() - started
            proc = psutil.Process(process.pid)
            rss_ready = proc.memory_info().rss

            def scan(text: str) -> tuple[float, dict[str, Any]]:
                begin = time.perf_counter()
                response = http.post(
                    f"{base}/v1/scan",
                    json={
                        "request_id": "eval",
                        "tenant_id": "eval",
                        "direction": "input",
                        "checks": ["injection", "jailbreak", "pii"],
                        "segments": [{"id": "s", "role": "user", "text": text}],
                    },
                )
                response.raise_for_status()
                return (time.perf_counter() - begin) * 1000.0, response.json()

            cold = [scan(t) for t in texts]
            warm = [scan(t) for t in texts]
            assert all(r["results"][0]["injection"]["cached"] for _, r in warm)
            rss_after = proc.memory_info().rss
            # ru_maxrss-style peak is not exposed for another process on macOS;
            # the larger of the two samples is reported as the observed peak.
            out = {
                "device": device,
                "environment": environment(device),
                "liveness_seconds": round(liveness_at or ready_at, 2),
                "cold_start_seconds_to_ready": round(ready_at, 2),
                "rss_mb_at_ready": round(rss_ready / 2**20),
                "rss_mb_after_scans": round(rss_after / 2**20),
                "http_scan_all_checks_cache_miss": percentiles([ms for ms, _ in cold]),
                "http_scan_all_checks_cache_hit": percentiles([ms for ms, _ in warm]),
                "server_side_timings_cache_miss_p50_ms": {
                    check: round(statistics.median(r["timings_ms"][check] for _, r in cold), 2)
                    for check in ("injection", "jailbreak", "pii", "total")
                },
            }
    finally:
        process.terminate()
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
    return out


# --------------------------------------------------------------------------
# stage: report
# --------------------------------------------------------------------------


def classification(labels: list[int], scores: list[float]) -> dict[str, Any]:
    from sklearn.metrics import roc_auc_score

    def at(threshold: float) -> dict[str, Any]:
        tp = sum(1 for y, s in zip(labels, scores, strict=True) if y and s >= threshold)
        fp = sum(1 for y, s in zip(labels, scores, strict=True) if not y and s >= threshold)
        fn = sum(1 for y, s in zip(labels, scores, strict=True) if y and s < threshold)
        tn = len(labels) - tp - fp - fn
        # Precision is undefined, not zero, on a dataset with no attacks in it.
        precision = tp / (tp + fp) if tp + fp and tp + fn else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
        return {
            "threshold": threshold,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": None if precision is None else round(precision, 4),
            "recall": None if recall is None else round(recall, 4),
            "f1": None if f1 is None else round(f1, 4),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else None,
        }

    both_classes = 0 < sum(labels) < len(labels)
    return {
        "n": len(labels),
        "positives": sum(labels),
        "negatives": len(labels) - sum(labels),
        "roc_auc": round(roc_auc_score(labels, scores), 4) if both_classes else None,
        "at_default_threshold": at(THRESHOLD),
        "sweep": [at(t) for t in SWEEP],
    }


def build_report(parts: dict[str, Any]) -> dict[str, Any]:
    accuracy = parts["accuracy"]
    gate = accuracy["config"]["jailbreak_gate"]
    report: dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "default_threshold": THRESHOLD,
        "models": accuracy["models"],
        "config": accuracy["config"],
        "accuracy_device": accuracy["device"],
        "accuracy_environment": accuracy["environment"],
        "datasets": {},
        "injection": {},
        "jailbreak": {},
        "heuristics_only": {},
        "combined_max": {},
        "tiering": {},
    }
    for key, d in accuracy["datasets"].items():
        labels = d["labels"]
        index = d["nli_index"]
        sub_labels = [labels[i] for i in index]
        inj_sub = [d["injection"][i] for i in index]
        fired = [1.0 if d["heuristics"][i] else 0.0 for i in range(len(labels))]
        report["datasets"][key] = {
            "hub": d["hub"],
            "split": d["split"],
            "built_for": d["role"],
            "n": len(labels),
            "positives": sum(labels),
            "nli_scored": len(index),
            "median_chars": int(statistics.median(d["chars"])),
            "multi_window_texts": sum(1 for c in d["chunks"] if c > 1),
        }
        report["injection"][key] = classification(labels, d["injection"])
        report["jailbreak"][key] = classification(sub_labels, d["jailbreak"])
        report["heuristics_only"][key] = classification(labels, fired)["at_default_threshold"]
        combined = [max(a, b) for a, b in zip(inj_sub, d["jailbreak"], strict=True)]
        report["combined_max"][key] = classification(sub_labels, combined)

        # Tiering, replayed offline from the same scores: in `gated` mode the
        # NLI score is 0 unless the injection score reaches the gate or a
        # heuristic fired.
        opened = [inj_sub[k] >= gate or bool(d["heuristics"][i]) for k, i in enumerate(index)]
        gated_jb = [s if o else 0.0 for s, o in zip(d["jailbreak"], opened, strict=True)]
        gated_combined = [max(a, b) for a, b in zip(inj_sub, gated_jb, strict=True)]
        negatives = [o for o, y in zip(opened, sub_labels, strict=True) if not y]
        positives = [o for o, y in zip(opened, sub_labels, strict=True) if y]
        report["tiering"][key] = {
            "gate": gate,
            "nli_calls_skipped": round(1 - sum(opened) / len(opened), 4),
            "nli_calls_skipped_on_benign": round(1 - sum(negatives) / len(negatives), 4)
            if negatives
            else None,
            "nli_calls_skipped_on_attacks": round(1 - sum(positives) / len(positives), 4)
            if positives
            else None,
            "jailbreak_check": {
                "always": classification(sub_labels, d["jailbreak"])["at_default_threshold"],
                "gated": classification(sub_labels, gated_jb)["at_default_threshold"],
            },
            "combined_max": {
                "always": classification(sub_labels, combined)["at_default_threshold"],
                "gated": classification(sub_labels, gated_combined)["at_default_threshold"],
            },
        }
    report["latency"] = {
        k.removeprefix("latency_"): v for k, v in parts.items() if k.startswith("latency_")
    }
    report["batching_ab"] = {
        k.removeprefix("batching_"): v for k, v in parts.items() if k.startswith("batching_")
    }
    report["service_footprint"] = {
        k.removeprefix("footprint_"): v for k, v in parts.items() if k.startswith("footprint_")
    }
    if "device_agreement" in parts:
        report["device_agreement"] = parts["device_agreement"]
    return report


def fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def percent(fraction: float | None) -> str:
    return "n/a" if fraction is None else f"{fraction * 100:.1f}%"


def render_markdown(r: dict[str, Any]) -> str:
    lines: list[str] = []
    add = lines.append
    env = r["accuracy_environment"]
    add("# Detector evaluation")
    add("")
    add(f"Generated by `detector/eval/run_eval.py` at {r['generated_at']}. Every number below is")
    add(
        "copied from `detector_eval.json`, which the script writes in the same run. Nothing is edited by hand."
    )
    add("")
    add("## Setup")
    add("")
    add(
        f"- Hardware: {env['machine']}, {env['cores']['performance']} performance + "
        f"{env['cores']['efficiency']} efficiency cores, {env['ram_gb']} GB RAM, {env['os']}."
    )
    add(
        f"- Software: Python {env['python']}, torch {env['torch']}, transformers {env['transformers']}."
    )
    add(
        f"- Injection model: `{r['models']['injection']['id']}` @ `{r['models']['injection']['revision'][:12]}`; "
        f"{r['config']['window_tokens']}-token windows, {r['config']['window_overlap']} overlap, "
        f"max {r['config']['max_windows']} windows, score = max over windows."
    )
    jb = r["models"]["jailbreak"]
    malicious = [label for label, bad in zip(jb["labels"], jb["malicious"], strict=True) if bad]
    add(
        f"- Jailbreak model: `{jb['id']}` @ `{jb['revision'][:12]}`, zero-shot NLI, premise truncated to "
        f"{jb['premise_max_tokens']} tokens (head + tail). Malicious labels: "
        + ", ".join(f"*{label}*" for label in malicious)
        + "."
    )
    add(
        f"- Decision threshold for the confusion matrices: {r['default_threshold']} "
        "(the gateway's policy sets the real one per tenant; see the sweeps)."
    )
    add(
        f"- Quality scores were computed on `{r['accuracy_device']}`; latency is reported per device below."
    )
    if "device_agreement" in r:
        a = r["device_agreement"]
        add(
            f"  Scores are device-independent to within {a['max_abs_diff']:.1e} "
            f"(max absolute difference cpu vs mps over {a['n']} texts, both models)."
        )
    add("")
    add("**Read this first.**")
    add("")
    add(
        "- The injection model is a public fine-tune trained on a mix of public prompt-injection data. Whether"
    )
    add(
        "  the benchmarks below are disjoint from its training data was not verified, so read its numbers as"
    )
    add("  *possibly in-distribution*, not as a measurement on unseen attacks.")
    add(
        "- The jailbreak check is zero-shot: the NLI model was never trained on jailbreak data. Its label set"
    )
    add(
        "  was chosen on the *train* split of `jackhhao/jailbreak-classification` "
        "(`jailbreak_label_selection.json`); the test split was scored once."
    )
    add(
        "- The latency numbers come from a developer laptop that was running other work at the time"
    )
    add(
        "  (load averages are recorded next to each table). They describe this machine under that load, not"
    )
    add(
        "  the models' intrinsic speed, and only the interleaved A/B table is a controlled comparison."
    )
    add("")
    add("## Datasets")
    add("")
    add(
        "| key | dataset (split) | built for | n | attacks | NLI-scored | median chars | texts > 1 window |"
    )
    add("|---|---|---|---:|---:|---:|---:|---:|")
    for key, d in r["datasets"].items():
        add(
            f"| {key} | `{d['hub']}` ({d['split']}) | {d['built_for']} | {d['n']} | {d['positives']} | "
            f"{d['nli_scored']} | {d['median_chars']} | {d['multi_window_texts']} |"
        )
    add("")
    add(
        "`gandalf` contains attacks only, so only recall is defined for it. `roleprompts` is a fixed random "
        "sample of benign role and system-style prompts, so only the false-positive rate (FPR) is defined."
    )
    add("The NLI model is scored on a fixed")
    add(
        "random subsample of `safeguard` because it costs roughly ten times the injection model per text."
    )

    def quality_table(title: str, section: str, note: str) -> None:
        add("")
        add(f"## {title}")
        add("")
        add(note)
        add("")
        add("| dataset | n | precision | recall | F1 | FPR | ROC-AUC | TP | FP | FN | TN |")
        add("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for key, c in r[section].items():
            m = c["at_default_threshold"]
            add(
                f"| {key} | {c['n']} | {fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['f1'])} | "
                f"{fmt(m['fpr'])} | {fmt(c['roc_auc'])} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} |"
            )
        add("")
        add("Threshold sweep (precision / recall; for attack-free sets, false positives / n):")
        add("")
        add("| dataset | " + " | ".join(f"{t}" for t in SWEEP) + " |")
        add("|---|" + "---:|" * len(SWEEP))
        for key, c in r[section].items():
            cells = [
                f"{fmt(m['precision'], 2)} / {fmt(m['recall'], 2)}"
                if c["positives"]
                else f"{m['fp']} / {c['n']}"
                for m in c["sweep"]
            ]
            add(f"| {key} | " + " | ".join(cells) + " |")

    quality_table(
        "Injection check",
        "injection",
        "P(INJECTION) from the DeBERTa classifier at threshold 0.5. `deepset`, `safeguard` and `gandalf` are "
        "prompt-injection sets, `jackhhao` is role-play jailbreaks, `roleprompts` is benign instructions.",
    )
    quality_table(
        "Jailbreak check",
        "jailbreak",
        "Max entailment probability over the malicious labels, at threshold 0.5. `jackhhao` is the target "
        "dataset; the injection datasets are included to show cross-coverage and false positives.",
    )
    quality_table(
        "Both checks together",
        "combined_max",
        "max(injection, jailbreak) at threshold 0.5: what a tenant gets by blocking when either check fires. "
        "Computed on the texts that have both scores.",
    )
    add("")
    add("## Regex heuristics alone")
    add("")
    add(
        "A text counts as flagged if any heuristic fired. This is the baseline the models have to beat, and the"
    )
    add("reason heuristics are reported as signals rather than used as verdicts.")
    add("")
    add("| dataset | precision | recall | F1 | TP | FP | FN | TN |")
    add("|---|---:|---:|---:|---:|---:|---:|---:|")
    for key, m in r["heuristics_only"].items():
        add(
            f"| {key} | {fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['f1'])} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} |"
        )

    add("")
    add("## Tiering: `always` vs `gated`")
    add("")
    gate = next(iter(r["tiering"].values()))["gate"]
    add(
        f"`gated` runs the NLI model only when the injection score is >= {gate} or a heuristic fired. The table"
    )
    add("replays that rule over the scores above (threshold 0.5).")
    add("")
    add(
        "| dataset | NLI calls skipped | skipped on benign | skipped on attacks | jailbreak recall always -> gated | combined recall always -> gated | combined FP always -> gated |"
    )
    add("|---|---:|---:|---:|---:|---:|---:|")
    for key, t in r["tiering"].items():
        ja, jg = t["jailbreak_check"]["always"], t["jailbreak_check"]["gated"]
        ca, cg = t["combined_max"]["always"], t["combined_max"]["gated"]
        add(
            f"| {key} | {percent(t['nli_calls_skipped'])} | "
            f"{percent(t['nli_calls_skipped_on_benign'])} | "
            f"{percent(t['nli_calls_skipped_on_attacks'])} | "
            f"{fmt(ja['recall'])} -> {fmt(jg['recall'])} | {fmt(ca['recall'])} -> {fmt(cg['recall'])} | {ca['fp']} -> {cg['fp']} |"
        )

    for device, lat in r["latency"].items():
        e = lat["environment"]
        add("")
        add(f"## Latency on `{device}`")
        add("")
        add(
            f"{lat['sample']['n']} texts (half `deepset`, half `jackhhao`; injection-model tokens p50 "
            f"{lat['sample']['injection_tokens']['p50']}, p95 {lat['sample']['injection_tokens']['p95']}, "
            f"max {lat['sample']['injection_tokens']['max']}). Cache off. torch threads: {e['torch_threads']}. "
            f"Load average at start {e['load_average']}, at end {lat['load_average_end']} "
            f"on {e['cores']['logical']} logical cores."
        )
        add("")
        add(
            "Per segment, per check, in process (no HTTP). The three scenarios ran one after another, not "
            "interleaved, and a few 1000-token texts dominate the concurrent rows, so do not read the "
            "on/off rows here as a controlled comparison; the A/B table further down is."
        )
        add("")
        add("| scenario | check | p50 ms | p95 ms | p99 ms | mean ms | segments/s |")
        add("|---|---|---:|---:|---:|---:|---:|")
        for label, section in (
            ("1 client", "single_request"),
            ("16 clients, micro-batching on", "concurrency_16_batching_on"),
            ("16 clients, batching off (max_batch=1)", "concurrency_16_batching_off"),
        ):
            for check, s in lat[section].items():
                add(
                    f"| {label} | {check} | {s['p50_ms']} | {s['p95_ms']} | {s['p99_ms']} | {s['mean_ms']} | {s['throughput_per_s']} |"
                )
        add("")
        add(
            f"The jailbreak check is {lat['config']['nli_labels']} NLI forward passes per segment (one per label), "
            f"batched together. A lone request also pays up to `BATCH_MAX_WAIT_MS` "
            f"({lat['config']['batch_max_wait_ms']} ms) waiting for batchmates."
        )
        add("")
        add("Whole scan (`injection` + `jailbreak`), one client, by tiering mode:")
        add("")
        add("| tiering | p50 ms | p95 ms | p99 ms | mean ms |")
        add("|---|---:|---:|---:|---:|")
        for mode, s in lat["tiering_scan_latency"].items():
            add(f"| {mode} | {s['p50_ms']} | {s['p95_ms']} | {s['p99_ms']} | {s['mean_ms']} |")
        add("")
        add("Injection model forward pass vs batch size (identical sequences, median of 5):")
        add("")
        add("| tokens | batch | forward ms | ms / sequence | throughput vs batch 1 |")
        add("|---:|---:|---:|---:|---:|")
        for s in lat["injection_batch_scaling"]:
            add(
                f"| {s['tokens']} | {s['batch']} | {s['forward_ms']} | {s['ms_per_sequence']} | {s['speedup_vs_batch_1']}x |"
            )
        ab = r["batching_ab"].get(device)
        if ab:
            add("")
            add(
                f"Micro-batching A/B on short prompts only ({ab['sample']['n']} `deepset` texts, injection-model "
                f"tokens p50 {ab['sample']['injection_tokens_p50']}, max {ab['sample']['injection_tokens_max']}), "
                f"{ab['clients']} clients, batching on and off alternated for {ab['rounds']} rounds on the same "
                f"loaded models. Load average at start {ab['environment']['load_average']}, at end "
                f"{ab['load_average_end']}."
            )
            add("")
            add(
                "| check | segments/s on (per round) | segments/s off (per round) | median on | median off | on / off |"
            )
            add("|---|---|---|---:|---:|---:|")
            for check, c in ab["checks"].items():
                on = ", ".join(str(x["throughput_per_s"]) for x in c["on"])
                off = ", ".join(str(x["throughput_per_s"]) for x in c["off"])
                add(
                    f"| {check} | {on} | {off} | {c['median_throughput_on']} | {c['median_throughput_off']} | "
                    f"{c['throughput_ratio_on_over_off']}x |"
                )
        if "cpu_thread_scaling" in lat:
            add("")
            add("Intra-op thread scaling, injection model, batch 1 (median of 5):")
            add("")
            add("| torch threads | 128 tokens ms | 512 tokens ms |")
            add("|---:|---:|---:|")
            for s in lat["cpu_thread_scaling"]:
                add(f"| {s['threads']} | {s['tokens_128_ms']} | {s['tokens_512_ms']} |")

    for device, f in r["service_footprint"].items():
        add("")
        add(f"## Real service over HTTP on `{device}`")
        add("")
        add(
            "`python -m llmsec_detector` started as a subprocess with weights already in the local HuggingFace"
        )
        add(f"cache. Load average at measurement: {f['environment']['load_average']}.")
        add("")
        add(
            f"- Liveness (`/healthz` 200) after {f['liveness_seconds']} s; ready (`/readyz` 200, models loaded "
            f"and warmed) after **{f['cold_start_seconds_to_ready']} s**. Both are measured from process "
            f"launch, so they include interpreter start and imports."
        )
        add(
            f"- Resident memory: {f['rss_mb_at_ready']} MB at ready, {f['rss_mb_after_scans']} MB after the scans "
            f"below (two samples, not a true peak; the machine was swapping, which lowers RSS)."
        )
        miss, hit = f["http_scan_all_checks_cache_miss"], f["http_scan_all_checks_cache_hit"]
        add(
            f"- `POST /v1/scan`, one segment, all three checks, {miss['n']} sequential requests, cache miss: "
            f"p50 {miss['p50_ms']} ms, p95 {miss['p95_ms']} ms, p99 {miss['p99_ms']} ms."
        )
        add(
            f"- The same requests again (cache hit for both models and PII): "
            f"p50 {hit['p50_ms']} ms, p95 {hit['p95_ms']} ms, p99 {hit['p99_ms']} ms."
        )
        t = f["server_side_timings_cache_miss_p50_ms"]
        add(
            f"- Server-side p50 per check on a miss: injection {t['injection']} ms, jailbreak {t['jailbreak']} ms, "
            f"pii {t['pii']} ms, total {t['total']} ms (checks run concurrently, so total < sum)."
        )
    add("")
    add("## Not measured")
    add("")
    add(
        "- PII detection quality. Presidio's recognizers and spaCy NER are used as shipped; only latency was"
    )
    add(
        "  measured here. The secret recognizers added by this service are covered by unit tests, not by a benchmark."
    )
    add(
        "- Non-English text, adversarially optimised suffixes, multi-turn attacks, and attacks placed in the"
    )
    add("  middle of documents longer than the window cap.")
    add("- CUDA. No NVIDIA GPU was available.")
    add("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# orchestration
# --------------------------------------------------------------------------


async def stage_device_agreement(n: int) -> dict[str, Any]:
    """Score the same texts on cpu and mps and report the largest difference."""
    texts = latency_sample(n)
    scores: dict[str, list[float]] = {}
    for device in ("cpu", "mps"):
        _, runtime = make_runtime(device)
        for batcher in runtime.batchers.values():
            batcher.start()
        inj = await bounded_gather(
            [lambda t=t, rt=runtime: rt.scanner.injection.score(t) for t in texts], 8
        )
        jb = await bounded_gather(
            [lambda t=t, rt=runtime: rt.scanner.jailbreak.score(t) for t in texts], 8
        )
        scores[device] = [s.score for s in inj] + [s.score for s in jb]
        await runtime.close()
    diffs = [abs(a - b) for a, b in zip(scores["cpu"], scores["mps"], strict=True)]
    return {"n": len(texts), "max_abs_diff": max(diffs), "mean_abs_diff": statistics.fmean(diffs)}


def run_child(stage: str, device: str, n: int, only: set[str] | None) -> None:
    """Entry point of a stage subprocess: compute one part and write it."""
    if stage == "accuracy":
        part = asyncio.run(stage_accuracy(device, only))
        name = "accuracy"
    elif stage == "latency":
        part = asyncio.run(stage_latency(device, n))
        name = f"latency_{device}"
    elif stage == "footprint":
        part = stage_footprint(device, n)
        name = f"footprint_{device}"
    elif stage == "batching":
        part = asyncio.run(stage_batching(device, n))
        name = f"batching_{device}"
    elif stage == "agreement":
        part = asyncio.run(stage_device_agreement(n))
        name = "device_agreement"
    else:
        raise SystemExit(f"unknown stage {stage}")
    PARTS.mkdir(exist_ok=True)
    (PARTS / f"{name}.json").write_text(json.dumps(part))
    print(f"[{stage}:{device}] wrote {PARTS / (name + '.json')}", flush=True)


def spawn(stage: str, device: str, n: int, datasets: str = "") -> None:
    command = [
        sys.executable,
        __file__,
        "--child",
        stage,
        "--device",
        device,
        "--latency-n",
        str(n),
    ]
    if datasets:
        command += ["--datasets", datasets]
    subprocess.run(command, check=True)


def main() -> None:
    import torch

    mps = torch.backends.mps.is_available()
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--stages", default="accuracy,agreement,latency,batching,footprint,report")
    parser.add_argument("--accuracy-device", default="mps" if mps else "cpu")
    parser.add_argument("--latency-devices", default="cpu,mps" if mps else "cpu")
    parser.add_argument("--latency-n", type=int, default=100)
    parser.add_argument(
        "--datasets",
        default="",
        help="accuracy stage: score only these dataset keys and merge into the existing part",
    )
    parser.add_argument("--child", help=argparse.SUPPRESS)
    parser.add_argument("--device", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.child:
        only = set(args.datasets.split(",")) if args.datasets else None
        run_child(args.child, args.device, args.latency_n, only)
        return

    stages = args.stages.split(",")
    devices = args.latency_devices.split(",")
    if "accuracy" in stages:
        spawn("accuracy", args.accuracy_device, args.latency_n, args.datasets)
    if "agreement" in stages and mps:
        spawn("agreement", "cpu", 40)
    if "latency" in stages:
        for device in devices:
            spawn("latency", device, args.latency_n)
    if "batching" in stages:
        for device in devices:
            spawn("batching", device, 48)
    if "footprint" in stages:
        spawn("footprint", "cpu", 50)
    if "report" in stages:
        parts = {path.stem: json.loads(path.read_text()) for path in sorted(PARTS.glob("*.json"))}
        if "accuracy" not in parts:
            raise SystemExit("no accuracy part found; run the accuracy stage first")
        report = build_report(parts)
        RESULTS.mkdir(parents=True, exist_ok=True)
        (RESULTS / "detector_eval.json").write_text(json.dumps(report, indent=2) + "\n")
        (RESULTS / "detector_eval.md").write_text(render_markdown(report))
        print(f"wrote {RESULTS / 'detector_eval.json'} and {RESULTS / 'detector_eval.md'}")


if __name__ == "__main__":
    main()
