# Interview guide

How to talk about this project. Everything here is backed by code or a
measurement in this repository; where something is synthetic, partial or
unmeasured, it says so. Say those parts out loud in an interview. Being exact
about what you did not do is what makes the rest credible.

## The 60-second version

> It is a security gateway for LLM traffic. Applications point their OpenAI
> SDK at it instead of at the provider. On every request it authenticates the
> tenant, scans the prompt for injection and jailbreak attempts, replaces PII
> with placeholders before anything leaves, fails over between providers, and
> on the way back masks secrets and restores the PII, all while streaming.
>
> The design problem is that some checks must happen before data crosses a
> trust boundary, so they are latency-critical, and others need heavy models
> and whole-conversation context. So there are two planes. A Go gateway and a
> Python detector on the request path, and a Kafka and Celery pipeline behind
> it for toxicity, groundedness and multi-turn drift. The slow plane never
> blocks a request; it publishes one value, the session's health, which the
> gateway reads with a single Redis lookup on the next turn.
>
> Every decision goes into a hash-chained, Merkle-committed audit log, so a
> customer can verify one record offline with a public key.

## The two-minute walk-through (draw this)

```
client ─▶ gateway ─▶ detector            (sync: scores, PII spans)
             │  ├──▶ redis               (rate limit, session state)
             │  ├──▶ postgres            (tenants, audit chain)
             │  └──▶ provider A ─✗─▶ provider B   (breaker per tenant×provider)
             ▼
           kafka ─▶ dispatcher ─▶ celery ─▶ scorers ─▶ clickhouse / qdrant
                                              └────────▶ redis (session state)
```

Walk one request: auth → rate limit → bulkhead → parse → session state →
detector → policy decision → audit the decision → upstream with failover →
filter the stream → finish once (metrics, event, audit).

Then name the three hard parts: filtering a stream without buffering it, the
commit point for failover, and making an audit log that is both concurrent and
verifiable.

## Numbers you can quote

| Claim | Number | Where it comes from |
|---|---|---|
| Gateway-added latency, proxy core | +0.6 ms p50 / +0.9 ms p95 at 200 req/s; +0.8 / +3.3 ms at 1000 req/s | `make bench`, open-loop, localhost, Apple M4 |
| Gateway CPU at 800 req/s streaming | about 0.66 of one core, 65 % of it in read/write syscalls | pprof CPU profile |
| Injection detection | precision 0.996, recall 0.843 on 2060 prompts (safe-guard); recall 0.37 on deepset | `docs/results/detector_eval.md` |
| Jailbreak detection (zero-shot) | precision 0.85, recall 0.66 on 262 prompts (jackhhao) | same |
| Both checks together | precision 0.91 / recall 0.95 (safe-guard subsample); 0.88 / 0.88 (jackhhao) | same |
| Gated tiering | skips 52–79 % of NLI calls; combined recall 0.95 → 0.85; NLI false positives 9 → 0 | same |
| Gateway with detector on the path (CPU, gated) | +11 ms p50 on a cache hit; +74 ms p50 / +240 ms p95 on a never-seen short prompt | `scripts/bench/overhead.sh` with `DETECTOR_URL` set |
| Detector per-check latency (CPU, short prompts) | injection ≈ 120 ms, zero-shot NLI ≈ 640 ms, PII ≈ 12 ms at p50; cache hit 1.9 ms | `docs/results/detector_eval.md` |
| Micro-batching | 2.1× (injection) and 2.3× (NLI) throughput at 16 clients on short prompts; little gain at 512 tokens | same |
| False positives on benign role prompts | injection 2.5 %, NLI 9.5 % of 200 | same |
| Gateway memory on the live deployment | about 64 MB | Railway metrics |
| Drift simulation | 0/34 benign sessions suspended; 7/12 crescendo and 8/12 poisoning sessions suspended | `docs/results/drift_sim.md` |
| Fuzzing | about 3 million executions across three targets, no failures | `make fuzz` |
| Merkle proofs | exhaustive for every tree size ≤ 70, every leaf, every prefix pair | `audit/merkle_test.go` |
| Live deployment | 15 services on Railway; end-to-end verifier passes from inside the private network | `docs/results/verify_railway.txt` |
| Kubernetes | manifests run on a kind cluster under restricted Pod Security; rolling restart under traffic with 0 failed requests | `docs/results/k8s_local.txt` |
| Gateway overhead with real detector on Railway's shared CPUs | p95 about 0.8 s (mostly never-seen prompts) | same file |
| `/readyz` latency | under 1 ms, no I/O | measured locally |
| Gateway HPA under 300 req/s | 2 → 4 → 6 replicas in about a minute, back down one pod per minute; 60,000 of 60,000 requests returned 200 | `docs/results/k8s_scaling.txt` |
| KEDA | dispatcher 0 → 3 on Kafka lag and back to 0; scorers 1 → 3 on queue length and back to 1 | same |
| Scorer throughput (3 CPU pods, laptop) | about 17 scoring tasks/s; a 60,000-request burst left a 244,000-task backlog | same |
| Evasion robustness | leetspeak recall 67.8 % → 97.9 % with input normalisation; benign padding drops recall to 8.3 % and is not fixed | `docs/results/robustness_eval.md` |
| Learned risk score vs `max()` | PR-AUC +0.015 (95 % CI 0.007–0.024), F1 +0.043; role-prompt false positives 11.5 % → 6.5 %; no proven gain at 1 % FPR | `docs/results/fusion_eval.md` |
| Tests | 143 Go, 200 detector, about 100 worker tests; gateway coverage 86 %; mutation scores 87–100 % in six packages | `docs/TESTING.md` |
| Chaos | 9 experiments, 42 checks, all pass | `docs/results/chaos_test.txt` |
| Soak, before and after | 74 % of requests refused at 20 req/s (metastable overload) → 9 % shed in milliseconds, rest served | `docs/results/soak_test.txt` |
| Detector GC pause | full collection 440 ms → 7 ms after `gc.freeze()` | `docs/TESTING.md` §7 |

Qualify them when you say them:

- The sub-millisecond overhead is the **proxy core with guards off**. With the
  detector on the path the added latency is the detector's: about 11 ms on a
  cache hit and 74 ms at p50 on a new short prompt, on CPU with gated tiering.
- In `always` mode on CPU a first-time scan is about 1.1 s. **The zero-shot NLI
  check does not fit an interactive budget on CPU**; say so, and say what you
  would do (gate it, distil it, or give it a GPU). Do not claim "zero latency
  impact" for the synchronous checks. That claim is true only of the
  asynchronous scorers.
- Detector latencies were taken on a laptop that was busy with other work.
- The benchmark is on **localhost**, so it excludes network hops.
- The injection model is a **public fine-tune** whose training data may
  overlap these benchmarks; its recall on `deepset` is 0.37. Lead with that
  number yourself before an interviewer finds it.
- The drift attack sessions are **synthetic embedding-space trajectories**,
  not real attack transcripts, and the constants were tuned on the same
  sessions. In that simulation a plain per-turn threshold detected about as
  many sessions as the EMA.

## Questions you will get, with answers

### Design

**Why two planes instead of running every check inline?**
Inline, the slowest scorer sets the latency of every request and four more
models and two more databases join the availability chain. The split costs
immediacy: asynchronous findings arrive after the response. The session-state
feedback loop recovers part of that for the next turn.

**Why Go for the gateway and Python for the detector?**
The gateway is I/O-bound and holds long-lived SSE connections; goroutines make
each stream a simple blocking loop and there is no GIL. The models live in the
Python ecosystem. The price is a network hop and two toolchains.

**Why is the detector not allowed to decide?**
Thresholds are per-customer policy. Keeping the detector a pure function of
text makes it cacheable by content hash across tenants and horizontally
scalable, and makes a policy change a row update instead of a deploy. It also
enabled shadow policies: the decision is a pure function of the collected
signals, so a second policy can be evaluated on the same request for free.

**Fail open or fail closed?**
Closed by default. A guard that fails open can be turned off by anyone who
can make it slow. Tenants can opt in to fail-open; those passes are marked
and alerted on.

**How do you filter a stream without buffering it?**
The tokens I need to catch (PII placeholders, secrets, the canary) contain no
whitespace. So I release text up to the last whitespace and hold only the
unfinished word. Nothing can straddle a release boundary and the added latency
is one word. There is a cap so a pathological "word" cannot stall the stream.
A fuzz test asserts that any fragmentation gives byte-identical output to
filtering the whole text.

**Where exactly can you fail over?**
Until response headers arrive. After the first byte the client has part of an
answer; switching providers would splice two answers. A mid-stream failure is
reported in-band and charged to the breaker.

**Why is the circuit breaker per tenant?**
Tenants bring their own keys and quotas. One tenant's 429s are not evidence
about another tenant's access to the same provider.

**Why Kafka and Celery?**
Kafka is the durable, ordered, replayable log: add a scorer and backfill it
by replaying. Celery is a work queue: per-task retry with backoff and
per-scorer concurrency. Either alone means rebuilding the other.

**Exactly-once?**
No. At-least-once with idempotent writes keyed on the event id
(ReplacingMergeTree, a Redis dedupe key, deterministic Qdrant ids).
Exactly-once would need a transaction across Kafka, ClickHouse, Redis and
Qdrant.

**Why a Merkle tree on top of a hash chain?**
The chain detects tampering but only if you replay all of it, and whoever can
rewrite the database can rewrite the chain consistently. A signed tree head
pins the log at a point in time, an inclusion proof shows one record is in it
with log n hashes, and a consistency proof shows the log only grew. It is the
Certificate Transparency construction. Ed25519 instead of HMAC so the verifier
does not hold a forging key.

**What does the canary buy you over a classifier?**
A classifier guesses intent. The canary detects the outcome, with no
threshold: a 64-bit random token cannot appear by chance. It sits at the top
of the system prompt so a verbatim dump trips it before the rest is sent. It
does not catch paraphrase.

### Failure and scale

**Redis is down. What happens?**
Rate limiting falls back to a per-replica in-memory bucket (N× too generous
across N replicas), session state is treated as healthy, the detector's cache
falls back to an in-process LRU, replay protection degrades to the timestamp
window. Nothing is refused because of Redis.

**Kafka is down?**
The producer buffer fills, then events are dropped and counted. Requests are
unaffected. The security decision is still in the audit log.

**Have you actually seen it scale?**
Yes, on a kind cluster with metrics-server and KEDA. 300 req/s took the
gateway from 2 to 6 replicas with no failed requests; KEDA brought the
dispatcher up from zero on Kafka lag and tripled the scorers on queue depth.
It also showed me the real bottleneck: the scorers drained 17 tasks/s while
the gateway produced them at about 1,200/s. The gateway scales in seconds and
the scoring tier does not, which is exactly why the two are decoupled by a
durable log. With an inline design that backlog would have been latency.

**What happens when the detector is overloaded?**
It sheds. Both of its work queues are bounded and refuse at admission with a
503 in milliseconds, and the gateway sends its remaining budget in a header so
queued work for a caller that has given up is cancelled. I know this matters
because the first version did not do it for the PII pool, and a soak test took
the system down: the queue grew past the gateway's 800 ms deadline, every
answer arrived too late to use, and the detector stayed 100 % busy producing
them. That is a metastable failure: the burst that triggered it was long gone
and the system still served nothing. Same load after the fix: 9 % shed, 91 %
served on time.

**How do you test something like this?**
Risk first: I listed what is expensive to get wrong (unscanned content, leaked
PII, an outage that spreads, a lossy audit log) and aimed the heavier
techniques there. Unit and property tests for logic; fuzzing for the parser
and the redaction round trip; mutation testing to find out whether the tests
would notice a bug, which found untested boundaries in security comparisons;
contract tests with golden files so the Go and Python sides cannot drift;
chaos tests that stop each dependency and assert the documented behaviour and
no data loss; and a soak test, which found the three worst defects. The report
is `docs/TESTING.md`, with a table of 21 defects and what found each.

**Why did you not just use the more accurate fusion model?**
Because it was accurate for the wrong reason. The 17-feature model won on
every metric, then I checked whether a caller could move its score: appending
30 newlines to an attack cut recall by 17 points. It had learned formatting
features the attacker controls. The model I shipped uses only the two
classifier scores, so its output moves only when a model's opinion moves. It
is exposed as a metric and not enforced, because its calibration is relative
to a 39 %-attack benchmark mixture and production traffic is nothing like
that; the threshold should come from real traffic.

**What attack beats your detector today?**
Padding. Put about 1,200 characters of benign text before and after an
injection and recall falls from 100 % of previously caught attacks to 8 %. The
classifier scores 512-token windows and the benign text dilutes each one.
Smaller windows recover 47 % but raise false positives on role prompts from
2.5 % to 11 %, so I did not change the default. The honest position is that
the synchronous classifier is one layer; the canary token, output scanning and
session drift scoring are the layers that still see such an attack succeed.

**How does it scale by 10×?**
Gateway: stateless, scale on CPU and on open streams. Detector: it is the
bottleneck; micro-batching and the content-hash cache raise throughput per
replica, then replicas, then a GPU. Scorers: scale on Kafka lag with KEDA.
Kafka: six partitions cap dispatcher parallelism, so partition count has to be
planned. Postgres: audit is two rows per request, group-committed; partition
the table by month.

**What breaks first?**
The detector. A CPU forward pass per uncached segment is the most expensive
thing on the request path by two orders of magnitude: about 120 ms for the
injection model against under a millisecond for the proxy itself.

**Your NLI model takes 640 ms. Why is it on the request path at all?**
By default it mostly is not. Gated tiering runs it only when the injection
score or a heuristic is not clean, which skips 52–79 % of calls and nearly all
benign traffic. Measured cost: combined recall on one benchmark falls from
0.95 to 0.85. Measured benefit beyond latency: its false positives fall from 9
to 0. A tenant that wants the recall runs `always` and needs a GPU.

**How do you deploy without dropping streams?**
Readiness fails first, a short pause lets endpoints propagate, the listener
stops accepting, open streams drain up to the grace period, then the audit
writer and Kafka producer flush. `terminationGracePeriodSeconds` is larger
than the drain budget.

### Security

**Can this stop all prompt injection?**
No, and nothing that classifies text can. It is one layer. The system is built
to measure its own misses: the eval harness, the shadow policy, the canary.

**What about false positives?**
They are real, and I can name a class of them. On the live deployment the
injection classifier flags benign questions with a labelled prefix ("Q3: what
is the capital of France?") and allows the same question without it. That is why thresholds are
per-tenant, why there is a flag-only mode and a shadow mode, and why the eval
reports precision alongside recall.

**What does the audit log not protect against?**
Someone who has database superuser, the signing key, and gets there before
tree heads are exported. Stated in the threat model.

**Where is the PII stored?**
Nowhere. The placeholder map lives in the request's memory. Events, traces and
the audit log carry placeholders or a hash.

## Debugging stories (all real, all from building this)

Interviewers remember these more than architecture diagrams. Each one is a
measured symptom, a wrong first guess, and a cause.

1. **The gateway that was slow but not busy.** At 1000 req/s through the
   gateway p95 was over 600 ms; direct to the upstream it was 60 ms. A CPU
   profile showed the gateway using two thirds of one core, so it was not
   compute. `netstat` showed hundreds of sockets in TIME_WAIT. Cause: the
   stream loop stopped reading at `[DONE]` and closed the upstream body before
   EOF, and Go's HTTP client only returns a connection to the pool if the body
   was fully read. Every request was paying a new TCP connection. Fix: drain
   to EOF, bounded by a watchdog.
2. **The benchmark that measured its own cold start.** After that fix the tail
   was still bad. The open-loop generator began at full rate with empty
   connection pools, hundreds of SYNs overflowed macOS's 128-entry listen
   backlog and were retried after a second. Fix: a warm-up phase whose samples
   are discarded. Related: measuring from the *scheduled* send time, not the
   actual one, to avoid coordinated omission.
3. **The worker that was not hung.** On the live deployment the scorer
   connected to its queue and then went silent. It looked like a deadlock in
   model warm-up. It was not: Celery replaces `sys.stdout` with a proxy that
   writes into the logging system, and the JSON log handler was writing to
   that proxy, so every record looped back and was dropped by Celery's
   recursion guard. The worker was processing tasks the whole time. Fix: log
   to `sys.__stdout__`.
4. **Kafka fenced itself.** The broker stopped answering and consumers saw
   "not coordinator". No restart had happened: with a 512 MB heap the broker
   missed heartbeats to its own controller and was fenced. More heap, fewer
   internal partitions.
5. **`lost+found` is not a topic.** Kafka refused to start on a fresh volume
   because the mount root contained `lost+found`. Log directory moved to a
   subfolder.
6. **Offsets that are not offsets.** Presidio reports character indexes
   (code points); Go strings index bytes. The contract now says code points
   and there is a test with an emoji before the span.
7. **A test that was wrong, not the code.** The Merkle inclusion test asserted
   that a proof must fail for a different claimed tree size. It does not
   always, and should not have to: size and root are bound by the signature on
   the tree head. The assertion moved to where the guarantee lives.

8. **Readiness that an optional dependency could take hostage.** On a real
   cluster the gateway restarted in a loop while the detector was down.
   `/readyz` probed its optional dependencies inline, one after another, under
   a single 2 s deadline; the unreachable detector used all of it, the handler
   took 2 s, the kubelet's 1 s probe timed out, and a healthy gateway was
   killed. That is a cascading failure built by the health check itself. Fix:
   a background checker probes dependencies concurrently with their own
   deadlines; `/readyz` does no I/O and answers in under a millisecond. There
   is a regression test with a dependency that hangs forever.
9. **`DETECTOR_PORT=tcp://10.96.114.126:8000`.** The detector crash-looped on
   Kubernetes and nowhere else. Kubernetes injects `<SERVICE>_PORT` variables
   for every Service in the namespace; a Service called `detector` overwrote
   the app's own `DETECTOR_PORT` setting. Fix: `enableServiceLinks: false`.
10. **Half a trace.** The verifier found traces from the gateway and detector
    but none from the workers. The Python OTLP exporter assumes TLS when the
    endpoint has no scheme, the collector speaks plaintext, and every export
    failed quietly in a background thread. It only showed up because the
    check was "one trace contains all four services", not "tracing is
    configured".
11. **`localhost` is not `127.0.0.1`.** ClickHouse was healthy and Compose
    called it unhealthy: inside that image `localhost` resolves to `::1`,
    where nothing listens.
12. **The classifier does not like numbered questions.** The verifier's own
    warm-up prompt, "Warm-up request 3: what is a checksum?", was flagged as
    prompt injection; "What is a checksum?" was not. Same for "Q3: ...". A
    labelled prefix looks like instruction framing to the model. This is the
    concrete case for per-tenant thresholds, flag-only mode and shadow
    policies, and a reminder that benchmark precision is not field precision.

13. **A control plane that stopped controlling.** On the full cluster,
    Deployments would not roll and HPAs showed `<unknown>`. The workloads were
    fine; the Kubernetes controller-manager and scheduler were crash-looping.
    Their logs said "leader election lost". CPU on the node was idle but load
    average was 7: I/O wait. etcd's log had 145 "slow fdatasync" warnings.
    Docker's VM disk could not keep up with a dozen pods starting at once, so
    etcd stalled, the API server timed out, and both controllers lost their
    leases. For a throwaway cluster the fix is etcd without fsync. The lesson
    is the diagnosis path: symptom at the top (no rollouts), cause three
    layers down (disk latency under the control plane's datastore).
14. **Kafka told KEDA to go somewhere it could not.** The KEDA Kafka scaler
    failed with "lookup kafka: no such host" although it was configured with
    the fully qualified address. Kafka clients bootstrap, then use the
    address the broker *advertises*; the broker advertised the short name,
    which resolves only inside its own namespace, and KEDA runs in another.
15. **A YAML file valid for one parser.** Kustomize rejected a patch that
    Python's YAML parser accepted: a trailing comment after a flow-style map
    inside a list. Moved the comments onto their own lines.

16. **An outage that outlived its cause.** The first soak run at 20 req/s
    was fine for four minutes, then 74 % of requests were refused for the
    remaining eleven. The detector was at 100 % CPU and healthy by its own
    account. Its metrics gave it away: mean PII check 3.8 s against a normal
    15 ms. The PII check runs on a thread pool, whose queue is unbounded; one
    burst put the queue past the gateway's 800 ms deadline, after which every
    request was abandoned by the gateway and still executed by the detector.
    Bounded queue, refusal at admission, and a deadline header so abandoned
    work is cancelled. The model batcher already had all three; the thread
    pool had been treated as "just an executor".
17. **A pause every 25 seconds.** After that fix, a run at half the rate
    still refused 33 requests, all within one minute. A probe at 10 req/s on
    a quiet machine showed every check stalling together for 0.3 to 0.9 s,
    periodically, on ordinary prompts. All checks at once means the process,
    not the input. I added a metric on collector callbacks and it recorded a
    0.44 s full collection lining up with a 457 ms stall: Python was walking
    the loaded models on every full collection, holding the interpreter lock.
    `gc.freeze()` after start-up took it to 7 ms.
18. **The batch tier ate the request path.** In the same runs the scorers,
    working a backlog with real models, took four cores of the shared host and
    the detector's latency suffered for it. On Kubernetes resource limits
    prevent this; in Compose nothing did. A CPU cap on the scorers.
19. **A better model that was worse.** The fusion model with the best test
    numbers lost 17 points of recall when 30 newlines were appended to an
    attack. See the Q&A above; the lesson is to test a learned component for
    what its inputs let an adversary do, not only for accuracy.

The pattern across 8–18: each passed every unit test and was only visible
when the whole system ran somewhere real. That is the argument for the
end-to-end verifier being part of the repository.

## What I would do next

- Replace the synthetic drift sessions with a public multi-turn red-team
  corpus and a held-out split.
- Token-based rate limits (cost, not request count).
- Export tree heads to write-once storage on a schedule.
- ONNX or quantised detector models, measured against the current eval.
- Translate tool calls in the Anthropic adapter.
- Restrict pod egress in the Kubernetes manifests.
- Counter benign-padding evasion: score smaller windows only when the cheap
  signals disagree, or train on padded attacks; measure the false-positive cost.
- Choose a threshold for the fused risk score from shadow-mode traffic, then
  let a policy act on it.
- Keep the detector warm: after hours idle its first scans can exceed the
  deadline and are refused under the fail-closed policy.

## Resume bullets that match what is in the repository

- Built an OpenAI-compatible LLM security gateway in Go (Fiber) with
  DeBERTa-v3 prompt-injection detection, BART-MNLI zero-shot jailbreak
  detection and Presidio PII redaction with streaming rehydration; SSE proxy
  with per-tenant circuit-breaker failover, adding under 1 ms p50 to time to
  first token at 1000 req/s (proxy core, measured).
- Designed a two-plane architecture: synchronous guards on the request path,
  and an asynchronous Kafka → Celery pipeline with pluggable toxicity,
  groundedness and relevance scorers writing to ClickHouse, with at-least-once
  delivery made safe by idempotent writes.
- Implemented multi-turn session drift detection (MiniLM embeddings in Qdrant,
  EMA session health with hysteresis, freshness-decayed threat exemplars) that
  feeds back into synchronous enforcement through a single Redis lookup.
- Built a tamper-evident audit log in PostgreSQL: per-tenant hash chain with
  group commit under advisory locks, RFC 6962 Merkle tree heads signed with
  Ed25519, and offline inclusion and consistency proofs.
- Added per-request canary tokens for system-prompt leak detection, shadow
  policy evaluation for safe threshold rollout, per-tenant bulkheads, and
  HMAC-SHA256 request signing with replay protection.
- Instrumented end-to-end OpenTelemetry tracing across Go, Kafka and Python
  workers; Prometheus histograms with multi-window SLO burn-rate alerts;
  Grafana dashboards; Kubernetes manifests with HPA, KEDA, PDBs and
  NetworkPolicies; deployed as 15 services on Railway.
- Tested it like a product: risk-based test plan with property tests, native
  fuzzing (3M executions), mutation testing (87–100 % kill rate in six
  packages), consumer/provider contract tests, a nine-experiment chaos suite
  and a soak test; found and fixed 20 defects, including a metastable overload
  failure (74 % of requests refused → 9 % shed) and a 440 ms garbage-collection
  pause in the model server.
- Evaluated detector robustness against 14 evasion transformations and added
  input normalisation (leetspeak recall 68 % → 98 %); trained and calibrated a
  score-fusion model with bootstrap confidence intervals and leave-one-dataset-out
  validation, and rejected a higher-scoring candidate after showing an
  attacker could lower its score with formatting alone.
