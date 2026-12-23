# LLM Security Gateway

An OpenAI-compatible reverse proxy that sits between an application and its
LLM providers and enforces security policy on every request: prompt-injection
and jailbreak detection, PII redaction with rehydration, secret masking on
streamed output, per-tenant circuit-breaker failover, and a tamper-evident
audit log. Heavier analysis (toxicity, groundedness, relevance, multi-turn
session drift) runs asynchronously behind Kafka and feeds back into
enforcement without adding latency to the request.

**Live demo:** `https://gateway-production-e000f7cf.up.railway.app` (mock
upstream model; demo keys below).

```bash
curl -N https://gateway-production-e000f7cf.up.railway.app/v1/chat/completions \
  -H "Authorization: Bearer sk-demo-acme-4f1d9a7c2b6e" -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"Draft a note to priya.sharma@example.com about Thursday."}]}'
```

The upstream receives `[[EMAIL_ADDRESS_1]]`; the client receives the address
back, restored token by token in the stream.

## Architecture

```mermaid
flowchart LR
    C[Client / OpenAI SDK] -->|HTTPS + SSE| G

    subgraph sync["Synchronous plane: on the request path"]
        G[Gateway · Go/Fiber]
        D[Detector · FastAPI<br/>DeBERTa-v3 · BART-MNLI · Presidio]
        R[(Redis)]
        PG[(Postgres<br/>tenants · audit chain)]
        G -->|scan, hard deadline| D
        G <--> R
        G -->|group commit| PG
    end

    G -->|failover + per-tenant breaker| U[LLM providers]

    subgraph async["Asynchronous plane: never on the request path"]
        K[[Kafka · 6 partitions]] --> DSP[Dispatcher] --> CQ[[Celery]] --> S[Scorers]
        DSP --> CH[(ClickHouse)]
        S --> CH
        S <--> Q[(Qdrant)]
    end

    G -->|non-blocking produce| K
    S -->|session health| R
```

The rule between the planes: the synchronous plane never waits for the
asynchronous one. The only thing that flows back is one small value, the
session's health state, which the gateway reads with a single `HGET`.

| Component | Stack | What it does |
|---|---|---|
| [`gateway/`](gateway) | Go 1.27, Fiber, franz-go, pgx | Auth, HMAC signing, rate limit, policy, PII vault, stream filter, failover, audit, events |
| [`detector/`](detector) | Python, FastAPI, PyTorch, Presidio | Injection / jailbreak scores and PII spans, with dynamic micro-batching and a content-hash cache |
| [`workers/`](workers) | Python, confluent-kafka, Celery | Kafka → ClickHouse and scorer fan-out; toxicity, groundedness, relevance, session drift |
| [`deploy/`](deploy) | Compose, Kubernetes, Railway | Local stack, production manifests (HPA, PDB, NetworkPolicy, KEDA), hosted demo |

## What is interesting in here

- **Filtering a token stream without buffering it.** A placeholder or a secret
  can be split across SSE chunks. The filter releases text up to the last
  whitespace and holds only the unfinished word, so nothing straddles a
  boundary and added latency is one word. A property test fragments a response
  at 2000 random byte offsets and requires byte-identical output.
  [`guard/stream.go`](gateway/internal/guard/stream.go)
- **A PII vault with no database.** Placeholder mappings live in request
  memory only. Numbering by first appearance keeps placeholders stable across
  turns with no server-side session state.
  [`guard/vault.go`](gateway/internal/guard/vault.go)
- **Failover with an honest commit point.** Providers are tried in order until
  response headers arrive; after the first byte, a failure is reported in-band
  instead of splicing two answers. Breakers are per (tenant, provider).
  [`provider/router.go`](gateway/internal/provider/router.go),
  [`breaker/`](gateway/internal/breaker)
- **A hash-chained audit log that survives concurrency.** Per-tenant chains,
  length-prefixed hashing, group commit under a Postgres advisory lock, signed
  checkpoints, and a verifier that pinpoints the tampered row.
  [`audit/`](gateway/internal/audit)
- **One trace from HTTP request to asynchronous scorer.** W3C trace context is
  carried through Kafka record headers and Celery task headers.
- **Session drift.** An EMA of per-turn risk with hysteresis catches
  escalation that stays under the per-turn threshold, and decays stale threat
  intelligence. [`workers/README.md`](workers/README.md)

Design reasoning, rejected alternatives and failure modes are in
[`docs/DESIGN.md`](docs/DESIGN.md). What the system does and does not defend
against is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Measured

Everything below was measured, not estimated. Method and raw output are linked.

**Gateway overhead** (proxy core, guards off; open-loop load, localhost, Apple
M4; time to first token, streaming):

| Load | Direct to upstream p50 / p95 | Through gateway p50 / p95 | Added |
|---|---|---|---|
| 200 req/s | 52.8 / 53.7 ms | 53.5 / 54.6 ms | +0.6 / +0.9 ms |
| 1000 req/s | 52.5 / 62.3 ms | 53.3 / 65.5 ms | +0.8 / +3.3 ms |

Reproduce with `make bench`. The 1000 req/s run saturates a single laptop
running the load generator, the gateway and the mock together, so its tail is
noisy. Detector latency is reported separately in
[`docs/results/`](docs/results).

**Session drift simulation** (20-turn sessions, real MiniLM embeddings;
[`docs/results/drift_sim.md`](docs/results/drift_sim.md)): 0 of 34 benign
sessions reached `critical`; 7 of 12 crescendo and 8 of 12 context-poisoning
sessions did. Two caveats that matter: the attack sessions are synthetic
embedding-space trajectories rather than natural-language scripts, and in this
simulation a per-turn threshold detects about as many sessions as the EMA.
What the EMA adds is structural (a single turn cannot suspend a session;
sub-threshold risk accumulates). The constants were tuned on the same
sessions, so these are in-sample numbers.

## Run it

```bash
make up-stub   # full stack, stub detector models, starts in seconds
make up        # full stack with the real models (~8 GB RAM, downloads ~3 GB on first start)
make demo      # scripted walkthrough: blocking, PII, secrets, signing, rate limit, failover
make test      # Go (race detector), detector and worker test suites
```

Grafana is on `:3000`, Jaeger on `:16686`, Prometheus on `:9090`.

### Demo tenants

Seeded by `SEED_DEMO_TENANTS=1`. **These keys are public; they exist only for
the demo and are never loaded in a real deployment.**

| Tenant | Key | Policy |
|---|---|---|
| acme | `sk-demo-acme-4f1d9a7c2b6e` | Strict: block attacks, redact PII, fail closed |
| globex | `sk-demo-globex-8c3e5b1a9d7f` | Requires HMAC-signed requests (secret `demo-globex-signing-secret`) |
| initech | `sk-demo-initech-2a6f8d4c1e9b` | Monitor only: flag, fail open |
| umbrella | `sk-demo-umbrella-7e9b3c5a1f2d` | Regulated: PII is refused; synchronous audit |
| hooli | `sk-demo-hooli-5d2c7a9e3b1f` | 2 req/s rate limit |
| stark | `sk-demo-stark-9a1f3e7c5b2d` | Redact without rehydration; scans assistant turns |

## Repository layout

```
gateway/      Go module: cmd/{gateway,mockllm,loadgen,auditctl}, internal/...
detector/     FastAPI scoring service, eval harness
workers/      dispatcher, Celery scorers, drift simulation
db/           ClickHouse schema (Postgres migrations are embedded in the gateway)
deploy/       compose/, k8s/ (kustomize base + production overlay), railway/
docs/         DESIGN, THREAT_MODEL, CONTRACTS, results/
scripts/      demo walkthrough, benchmark, dashboard generator
```

## Limitations

Stated up front, because a security tool that hides its gaps is worse than
none: classifiers are English-centric and miss novel phrasing; the streaming
secret filter is pattern-based and does not catch secrets containing
whitespace; PII written by the model itself is not redacted unless assistant
turns are scanned; the Anthropic adapter covers text, not tool calls. The full
list is in [`docs/DESIGN.md`](docs/DESIGN.md#7-limitations).
