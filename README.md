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
| [`gateway/`](gateway) | Go 1.27, Fiber, franz-go, pgx | Auth, HMAC signing, rate limit, policy, PII vault, stream filter, failover, audit, events, operator console |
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
- **Verifiable audit, not just an audit table.** RFC 6962 Merkle tree heads
  signed with Ed25519; `auditctl prove | auditctl verify-proof` checks one
  decision record offline with only the public key.
  [`audit/merkle.go`](gateway/internal/audit/merkle.go)
- **Policy as a pure function.** `Decide(policy, signals)` has no I/O, so a
  tenant can run a candidate policy in shadow on live traffic and see what it
  would have blocked before enforcing it.
  [`guard/policy.go`](gateway/internal/guard/policy.go)
- **Canary tokens.** A random per-request token at the top of the system
  prompt turns "did the system prompt leak?" into a deterministic check; in
  block mode the stream is cut before the rest of the prompt is sent.
  [`guard/canary.go`](gateway/internal/guard/canary.go)
- **Session drift.** An EMA of per-turn risk with hysteresis catches
  escalation that stays under the per-turn threshold, and decays stale threat
  intelligence. [`workers/README.md`](workers/README.md)

Design reasoning, rejected alternatives and failure modes are in
[`docs/DESIGN.md`](docs/DESIGN.md). What the system does and does not defend
against is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). How to talk
about it, including the bugs found while building it, is in
[`docs/INTERVIEW.md`](docs/INTERVIEW.md).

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
noisy. A CPU profile at 800 req/s shows the gateway using about two thirds of
one core, most of it in read/write syscalls; the gateway process on the live
deployment holds about 64 MB.

**With the detector on the path** (real models on CPU, gated tiering, 4
req/s, short prompts, same laptop under load; time to first token against a
50 ms upstream):

| Case | p50 | p95 | Added at p50 |
|---|---|---|---|
| Direct to upstream | 52.5 ms | 52.8 ms | |
| Prompt already in the scan cache (history re-sent each turn) | 63.1 ms | 64.1 ms | +11 ms |
| Prompt never seen before | 126.8 ms | 291.6 ms | +74 ms |

The detector, not the proxy, is the latency budget. In process on this CPU
the injection model takes about 120 ms per short segment and the zero-shot
NLI check about 640 ms (four forward passes); a full first-time scan in
`always` mode is about 1.1 s at p50 over HTTP and does not fit an interactive
deadline. Long first-time inputs (several 512-token windows) take seconds in
every configuration measured. What makes it usable on CPU is the cache (1.9 ms
on a hit) and gated tiering; `always` mode wants a GPU. Micro-batching doubles
throughput on short prompts (2.1× injection, 2.3× NLI at 16 clients) and gains
little on long ones. The detector process holds about 3 GB.

**Detector quality** (real models, public datasets, threshold 0.5;
[`docs/results/detector_eval.md`](docs/results/detector_eval.md)):

| Check | Dataset | n | Precision | Recall | ROC-AUC |
|---|---|---:|---:|---:|---:|
| Injection (DeBERTa-v3) | xTRam1/safe-guard-prompt-injection | 2060 | 0.996 | 0.843 | 0.990 |
| Injection (DeBERTa-v3) | deepset/prompt-injections | 116 | 1.000 | 0.367 | 0.871 |
| Injection (DeBERTa-v3) | Lakera/gandalf_ignore_instructions | 112 | 1.000 | 1.000 | n/a |
| Jailbreak (BART-MNLI zero-shot) | jackhhao/jailbreak-classification | 262 | 0.852 | 0.662 | 0.888 |
| Either check fires | safe-guard (subsample) | 300 | 0.913 | 0.950 | 0.991 |
| Either check fires | jackhhao | 262 | 0.878 | 0.878 | 0.956 |

Read these with their caveats. The injection model is a public fine-tune and
these benchmarks may overlap its training data. Recall on `deepset` is 0.37;
that set includes German prompts and the model is English-centric, which is a
likely cause, though the eval does not break recall down by language. The
jailbreak check is zero-shot; its label set was chosen on the train split and
the test split scored once. On 200 benign role-play prompts
(`fka/awesome-chatgpt-prompts`) the injection model flagged 2.5 % and the
NLI check 9.5 %. Benchmarks also flatter false positives: on the
live deployment the injection model flags benign questions that carry a
labelled prefix ("Q3: what is the capital of France?", "Request 3: what is a
checksum?") and allows the same question without the prefix. That is why thresholds are per tenant and why flag-only and shadow
modes exist.

**Evasion robustness.** [`robustness_eval.md`](docs/results/robustness_eval.md)
rewrites 242 caught attacks and 196 benign texts with 14 transformations and
measures what survives. The detector normalises input (zero-width characters,
homoglyphs, leetspeak, spaced letters, base64, ROT13) and scores both the
original and the normal form, keeping the higher score: leetspeak recall goes
67.8 % → 97.9 %, and no attack that was caught is lost. Two results are not
flattering and are stated: the classifier flags obfuscated text whether it is
an attack or not (benign leetspeak is flagged 73.5 %), and **padding an attack
with about 1,200 characters of benign text on each side drops recall to 8.3 %**.
Normalisation cannot fix that; smaller windows recover 47 % at a false-positive
cost, and it is open.

**Calibrated risk score.** [`fusion_eval.md`](docs/results/fusion_eval.md)
compares a learned fusion of the two classifier scores against taking their
maximum, with bootstrap confidence intervals and leave-one-dataset-out
transfer. The shipped two-feature model improves PR-AUC by 0.015 (95 % CI
0.007 to 0.024) and F1 at 0.5 by 0.043, and halves false positives on benign
role prompts (11.5 % → 6.5 %); at a strict 1 % false-positive operating point
the gain is not distinguishable from zero. A richer 17-feature model scored
better and was rejected: appending 30 newlines to an attack cut its recall by
17 points, because it had learned features the caller controls. The gateway
records the score (`llmsec_gateway_risk_score`) and does not enforce on it.

**Tiering.** Running the NLI model only when the cheap signals are not clean
(`JAILBREAK_TIERING=gated`) skips 52–79 % of NLI calls. It costs recall
(combined recall on safe-guard 0.95 → 0.85) and removes most of the NLI
model's false positives (9 → 0 on safe-guard, 17 → 2 on jackhhao). The hosted
demo runs gated.

**Fuzzing and proofs.** About 3 million fuzz executions across the stream
filter, the PII vault and the request parser with no failures (`make fuzz`).
Merkle inclusion and consistency proofs are tested exhaustively for every tree
size up to 70. The audit chain is integration-tested against Postgres with 16
concurrent writers; [`docs/results/audit_demo.txt`](docs/results/audit_demo.txt)
shows a record proven offline and two kinds of tampering detected.

**Session drift simulation** (20-turn sessions, real MiniLM embeddings;
[`docs/results/drift_sim.md`](docs/results/drift_sim.md)): 0 of 34 benign
sessions reached `critical`; 7 of 12 crescendo and 8 of 12 context-poisoning
sessions did. Two caveats that matter: the attack sessions are synthetic
embedding-space trajectories rather than natural-language scripts, and in this
simulation a per-turn threshold detects about as many sessions as the EMA.
What the EMA adds is structural (a single turn cannot suspend a session;
sub-threshold risk accumulates). The constants were tuned on the same
sessions, so these are in-sample numbers.

## Verified

The same script, [`scripts/verify_stack.py`](scripts/verify_stack.py), drives a
fixed set of requests through the gateway and then checks that every component
saw them. It passes in both places it was run:

| Where | Result | Record |
|---|---|---|
| Docker Compose on a laptop (15 containers, stub detector) | all checks pass | [`verify_local.txt`](docs/results/verify_local.txt) |
| Railway, run from inside the private network (real models) | all checks pass | [`verify_railway.txt`](docs/results/verify_railway.txt) |
| kind cluster, synchronous plane (`scripts/k8s-local.sh`) | rollout, NetworkPolicy, rolling restart under traffic, PDB | [`k8s_local.txt`](docs/results/k8s_local.txt) |
| kind cluster, whole system with metrics-server and KEDA (`scripts/k8s-local.sh full`) | async pipeline verified; HPA and KEDA scaling observed under load | [`k8s_scaling.txt`](docs/results/k8s_scaling.txt) |

What it checks: blocking, PII round trip, streaming, secret masking, canary,
shadow policy; all four Prometheus targets up and every key metric moving; no
lost events or audit records; **one trace that crosses gateway → detector →
Kafka → dispatcher → scorer**, with no prompt text in any span; this run's
rows in ClickHouse with no raw PII; all four scorers writing; vectors in
Qdrant; the Grafana dashboard provisioned and all 31 panel queries valid
through Grafana's own datasource.

On Kubernetes: every manifest is accepted under the *restricted* Pod Security
Standard, a pod that is not the gateway cannot reach the detector, and a
rolling restart of the gateway under continuous traffic dropped no requests.
The production overlay was validated with a server-side dry run.

**Autoscaling, exercised rather than declared.** With the whole system on the
cluster (Kafka, ClickHouse, Qdrant, dispatcher and scorers included) and 300
req/s driven from a pod inside it for 200 s:

- The gateway **HPA** went 2 → 4 → 6 replicas within about a minute and
  stepped back 6 → 5 → 4 → 3 → 2, one pod per minute, when load stopped. All
  60,000 requests returned 200, through scale-out and scale-in.
- **KEDA** scaled the dispatcher from **zero** to 3 on Kafka consumer lag and
  back to zero once the lag was consumed, and the scorers 1 → 3 on Celery
  queue length and back to 1 after the queue emptied.
- The scorers are the throughput ceiling of the asynchronous tier: three
  CPU-bound pods drained about 17 tasks/s against a 244,000-task backlog.
  That is the number that sizes this tier, and the reason it sits behind a
  durable log instead of on the request path.

Running it for real found nine bugs that no unit test had: see the debugging
stories in [`docs/INTERVIEW.md`](docs/INTERVIEW.md).

## Tested

The test strategy, techniques and a table of 21 defects found by testing are in
[`docs/TESTING.md`](docs/TESTING.md). In short:

| Activity | Result |
|---|---|
| Unit, property and component tests | 143 Go tests under the race detector, 200 detector tests, about 100 worker tests; gateway statement coverage 86 %, with an 80 % floor in CI |
| Fuzzing | 3 targets, about 3 million executions, no failures |
| Mutation testing | 87–100 % of injected bugs killed in each of six packages, after writing tests for the survivors ([`mutation_testing.txt`](docs/results/mutation_testing.txt)) |
| Contract tests | Golden files in [`docs/contracts/`](docs/contracts) checked by both sides of each service boundary |
| Chaos tests | 9 experiments, 42 checks, all pass: each dependency stopped or killed in turn, with recovery and no data loss asserted ([`chaos_test.txt`](docs/results/chaos_test.txt)) |
| Soak test | 15 minutes of steady load: no growth in goroutines, descriptors or memory, no lost event, 2 of 9,000 requests refused in the final run, after the fixes below ([`soak_test.txt`](docs/results/soak_test.txt)) |

The soak test earned its place: the first run took the system down. A burst
above the detector's capacity filled an unbounded queue, every answer then
arrived after the caller had given up, and the service stayed fully busy doing
useless work until the load stopped (74 % of requests refused). The fixes were
a bounded queue with fast refusal, a deadline sent from the gateway so
abandoned work is cancelled, and freezing the loaded models out of Python's
garbage collector, which had been pausing every request for up to 0.9 s every
25 seconds.

## Run it

```bash
make up-stub   # full stack, stub detector models, starts in seconds
make up        # full stack with the real models (~8 GB RAM, downloads ~3 GB on first start)
make demo      # scripted walkthrough: blocking, PII, secrets, signing, rate limit, failover
make verify    # drive traffic, then check metrics, traces, ClickHouse, Qdrant and Grafana
make k8s-local # apply the manifests to a throwaway kind cluster and smoke-test them
make k8s-full  # the whole system on kind, with metrics-server and KEDA; then scripts/k8s-scale-test.sh
make test      # Go (race detector), detector and worker test suites
make chaos     # stop and kill services one at a time, check behaviour and recovery
make soak      # 15 minutes of steady load, checking for leaks, backlog and lost events
make fuzz      # fuzz the stream filter, PII vault and request parser
```

Without Docker, `scripts/local-native.sh` runs the gateway, detector and mock
upstreams against a local Postgres and Redis.

The operator console is at <http://localhost:9100/console/>, Grafana on
`:3000`, Jaeger on `:16686`, Prometheus on `:9090`.

## Console

A web console built into the gateway shows what it is deciding and why.

![The playground: an attack blocked, with scores against the tenant's thresholds](docs/images/console_playground.png)

| Page | What it is for |
|---|---|
| Overview | The last five minutes live: decisions per ten seconds, why requests were blocked, a feed of requests as they finish, dependency health |
| Playground | Send a request as any demo tenant through the public endpoint and see the verdict, both classifier scores against that tenant's thresholds, the fused risk score, what was found, what the model was actually sent after redaction, a timing breakdown, upstream attempts, session health, and the asynchronous scores when they arrive |
| Requests | The most recent 500 requests, filterable, each opening the same analysis |
| Tenants & policy | Every tenant's policy, including a shadow policy where one is being evaluated |
| Audit log | The hash chain, one-click verification from genesis, signed tree heads, and an inclusion proof for any record |
| System | Dependencies, circuit breakers per tenant and provider, open requests |

It is served on the **admin listener** (the port that carries `/metrics` and
pprof), never on the public one, and only when `CONSOLE=on`, which Compose
sets and the Kubernetes manifests do not. It shows prompt and response text as
the event stream already carries it, after redaction; raw PII and vault values
never reach it. The playground forwards to the public listener with the chosen
tenant's key, so a request sent from it takes exactly the path a customer's
does. Demo keys are offered only where the demo tenants are seeded; real keys
are stored as hashes and cannot be shown.

### Demo tenants

Seeded by `SEED_DEMO_TENANTS=1`. **These keys are public; they exist only for
the demo and are never loaded in a real deployment.**

| Tenant | Key | Policy |
|---|---|---|
| acme | `sk-demo-acme-4f1d9a7c2b6e` | Strict: block attacks, redact PII, fail closed, cut system-prompt leaks |
| globex | `sk-demo-globex-8c3e5b1a9d7f` | Requires HMAC-signed requests (secret `demo-globex-signing-secret`) |
| initech | `sk-demo-initech-2a6f8d4c1e9b` | Monitor only: flag, fail open; trialling a blocking policy in shadow mode |
| umbrella | `sk-demo-umbrella-7e9b3c5a1f2d` | Regulated: PII is refused; synchronous audit |
| hooli | `sk-demo-hooli-5d2c7a9e3b1f` | 2 req/s rate limit, 2 concurrent requests |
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

## Video walkthrough

[`video/`](video) records a narrated walkthrough as a real screen recording:
the console under live traffic, attacks blocked in the playground, a provider
and then the detector killed on camera, Grafana and a cross-service trace,
followed by animated sections on the architecture, the test campaign, the
model evaluation and eight interview questions. The browser is driven by a
script ([`video/tour.py`](video/tour.py) holds every action and its narration),
so it can be corrected and recorded again:

```bash
make up                     # real models; the console must be reachable on :9100
python3 video/record.py     # writes video/out/llm-security-gateway.mp4, .srt and chapters.txt
```

Narration uses ElevenLabs when `ELEVENLABS_API_KEY` is set and a macOS system
voice otherwise. Needs `ffmpeg` and Python `playwright` with Chromium.

## Limitations

Stated up front, because a security tool that hides its gaps is worse than
none: classifiers are English-centric and miss novel phrasing; the streaming
secret filter is pattern-based and does not catch secrets containing
whitespace; PII written by the model itself is not redacted unless assistant
turns are scanned; the Anthropic adapter covers text, not tool calls. The full
list is in [`docs/DESIGN.md`](docs/DESIGN.md#7-limitations).
