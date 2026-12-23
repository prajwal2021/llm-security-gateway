# Design

This document explains why the system is shaped the way it is. For each
decision it names the alternative that was rejected and what the chosen option
costs. Interfaces are specified in [CONTRACTS.md](CONTRACTS.md); attacker
models in [THREAT_MODEL.md](THREAT_MODEL.md); measurements in
[results/](results/).

## 1. Problem

An application that sends user text to an LLM has four problems a normal API
gateway does not solve:

1. **The input is an attack surface.** Prompt injection and jailbreaks arrive
   as ordinary text, including inside tool results and retrieved documents.
2. **The input contains things that must not leave.** Users paste emails,
   phone numbers and credentials into prompts, and the upstream is a third
   party.
3. **The output is untrusted too.** A model can emit a secret it saw in
   context.
4. **Attacks span turns.** A conversation can be steered somewhere harmful in
   twenty steps, none of which is individually alarming.

Problems 1–3 must be handled before bytes cross a trust boundary, so they are
latency-critical. Problem 4, and quality scoring in general, needs heavier
models and whole-session context, and cannot be allowed to slow requests down.
That tension is the architecture.

**Goals.** Drop-in OpenAI-compatible endpoint. Multi-tenant with per-tenant
policy. Gateway-added latency small relative to model latency and bounded in
the worst case. No single dependency outage takes the product down. Every
security decision is recorded in a way that can be shown not to have been
altered.

**Non-goals.** It is not a model, a prompt-management tool or a general API
gateway. It does not claim to stop all prompt injection; no classifier does.
It is one layer of defence and is built to make its own misses measurable.

## 2. Architecture

```mermaid
flowchart LR
    C[Client / SDK] -->|OpenAI API + SSE| G

    subgraph sync["Synchronous plane (on the request path)"]
        G[Gateway<br/>Go / Fiber]
        D[Detector<br/>FastAPI + DeBERTa + BART-MNLI + Presidio]
        R[(Redis<br/>rate limit, session state, scan cache)]
        PG[(Postgres<br/>tenants, audit chain)]
        G -->|scan, 800 ms deadline| D
        G <-->|token bucket, HGET session| R
        G -->|group commit| PG
        D <--> R
    end

    G -->|failover + circuit breaker| U1[Provider A]
    G -.-> U2[Provider B]

    subgraph async["Asynchronous plane (never on the request path)"]
        K[[Kafka<br/>llm.interactions, 6 partitions]]
        DSP[Dispatcher]
        CQ[[Celery / Redis]]
        S[Scorers<br/>toxicity, groundedness, relevance, drift]
        CH[(ClickHouse)]
        Q[(Qdrant)]
        K --> DSP --> CQ --> S
        DSP --> CH
        S --> CH
        S <--> Q
    end

    G -->|fire and forget| K
    S -->|session health| R

    G & D & DSP & S -.->|OTLP| O[OTel Collector → Jaeger]
    G & D & DSP & S -.->|/metrics| P[Prometheus → Grafana]
```

Two planes with one rule between them: **the synchronous plane never waits for
the asynchronous one.** The only thing that flows back is a single small value
(the session's state) that the gateway reads from Redis with a
few-millisecond budget.

## 3. Request lifecycle

1. **Authenticate.** `Authorization: Bearer` → SHA-256 → lookup in an in-memory
   tenant snapshot. If the tenant has a signing secret, verify the
   HMAC-SHA256 signature, its timestamp window, and that it has not been seen
   before.
2. **Rate limit.** One Redis round trip running a Lua token bucket.
3. **Parse.** Decode into raw field maps so unknown fields survive.
4. **Session state.** One `HGET`. `critical` sessions stop here.
5. **Input guard.** Send user and tool messages to the detector under a hard
   deadline. Apply the tenant's policy to the scores: block, flag, or
   redact PII into placeholders.
6. **Audit the decision** (before acting on it).
7. **Route upstream.** First healthy provider by the tenant's order; fail over
   on timeouts, 5xx and 429 until headers arrive.
8. **Relay.** For streams, filter each SSE chunk: mask secrets, rehydrate PII
   placeholders, flush per event.
9. **Finish, exactly once.** Emit metrics, publish the Kafka event, queue the
   completion audit record, end the span.
10. **Later, off the request path.** Dispatcher writes the event to
    ClickHouse and fans it out to scorers; the drift scorer updates the
    session's state in Redis, which step 4 of the *next* request reads.

## 4. Decisions

### 4.1 Two planes

*Decision.* Checks that must precede a trust-boundary crossing run
synchronously. Everything else is asynchronous behind Kafka.

*Rejected.* Running all scorers inline. Toxicity, NLI groundedness and
embedding lookups together cost hundreds of milliseconds on CPU and scale with
response length; they would dominate latency and couple availability to four
more models and two more databases.

*Cost.* Asynchronous findings arrive after the response has been delivered.
They can inform the next request, alert a human and feed analytics; they
cannot un-send an answer. The session-state feedback loop (4.10) is how the
slow plane still influences enforcement.

### 4.2 Go for the gateway, Python for the models

*Decision.* The proxy is Go; anything that runs a model is Python.

*Why.* The gateway is I/O-bound and holds thousands of long-lived SSE
connections. Goroutines make each stream a cheap blocking loop, there is no
GIL, and a static binary in a distroless image starts in milliseconds, which
matters for autoscaling. The model ecosystem (Transformers, Presidio,
sentence-transformers) is Python; rewriting inference in Go would be effort
spent in the wrong place.

*Cost.* A network hop between gateway and detector (~1 ms on a cluster
network, serialisation included) and two toolchains.

### 4.3 The detector is mechanism, the gateway is policy

*Decision.* The detector returns scores and spans and never says "block".
Thresholds and actions are per-tenant data in Postgres, evaluated in the
gateway.

*Why.* Different customers want different trade-offs from the same model
(a bank blocks at 0.6; an internal tool flags at 0.9). Keeping the detector
stateless and policy-free means it scales as a pure function, its results are
cacheable by content hash across tenants, and a policy change is a row update
that takes effect at the next 30-second refresh with no deploy. The policy in
force is hashed into a `policy_version` and written into every audit record,
so "which rules were applied to this request" has an answer.

### 4.4 Fail closed by default

*Decision.* If the detector errors or exceeds its deadline, the request is
refused (`503 detector_unavailable`) unless the tenant has explicitly chosen
`fail_open`.

*Why.* A guard that fails open can be switched off by whoever can make it
slow: send a few very long prompts, and while the detector is saturated
everything passes unscanned. Failing closed turns an attack on the guard into
an availability incident instead of a security one, and that is the right
default for a security product. Tenants for whom availability matters more
opt out, and those passes are marked (`detector_error: true`) and alerted on.

### 4.5 PII: a per-request vault, not a database

*Decision.* PII is replaced with typed, numbered placeholders
(`[[EMAIL_ADDRESS_1]]`) before the request goes upstream. The
placeholder→value map lives in the request's memory and is used to rehydrate
the response.

*Rejected.* A persistent token vault (store the mapping, return a token).
That creates a database of exactly the data we are trying to protect, with its
own access control, retention and breach surface.

*How it stays consistent across turns without state.* Placeholders are
numbered by first appearance in the conversation. Clients resend the whole
history on every turn and history is prefix-stable, so the same value gets the
same number every time.

*A subtlety.* The assistant turns in that history were rehydrated before the
client saw them, so they contain the raw values again, and by default only
user and tool messages are scanned. After redacting the scanned messages, the
vault therefore does a literal replace of every value it holds across *all*
messages. Without that second pass the PII hidden in a user turn would go
upstream inside the assistant turn that quoted it.

*Offsets.* Presidio reports spans as Python string indices, which are code
points; Go strings are bytes. Applying one as the other corrupts any text with
a non-ASCII character before the span. The contract states code points, and
the gateway converts.

*Cost.* The model reasons about a placeholder instead of the value (it cannot
tell you the domain of an email it never saw). Models occasionally mangle a
placeholder, in which case it is passed through un-rehydrated.

### 4.6 Filtering a stream without buffering it

*Problem.* A placeholder or a secret can be split across SSE chunks
(`[[EMAIL_ADD` + `RESS_1]]`). Per-chunk filtering misses it; buffering the
whole response defeats streaming.

*Decision.* Both kinds of token are whitespace-free. So text is released up to
the last whitespace seen, and only the trailing unfinished word is held back.
Added latency is at most one word; no token can straddle a release boundary.
The hold is capped (512 bytes) so a pathological "word" cannot stall the
stream.

*Verified by.* A property test that fragments a response at 2000 random byte
positions (including inside multi-byte characters) and requires output
identical to filtering the whole text at once.

*Cost.* Patterns that contain whitespace (a multi-line PEM private key) are
not caught on the streaming path.

### 4.7 Failover and the circuit breaker

*Decision.* Providers are tried in the tenant's order. An attempt fails over
on connection error, header timeout, 408/429/5xx/529. It does **not** fail
over on other 4xx: that means the request is wrong, and sending it to a second
provider spends quota to get the same error.

*The commit point.* Failover is possible only until response headers arrive.
After the first byte has gone to the client there is no way to switch upstream
without splicing two different answers together. A stream that dies midway is
reported in-band (`upstream_stream_interrupted`), counted against the breaker,
and not retried.

*Breaker scope.* One breaker per (tenant, provider). Tenants bring their own
keys and quotas, so one tenant's 429s say nothing about another's access. A
shared breaker would let a single tenant open the circuit for everyone.

*Breaker shape.* Rolling 10 s failure-rate window with a minimum request
count (a single failure at low traffic is not a trend); open for 5 s, doubling
to a cap while probes keep failing; half-open admits two probes rather than
the whole backlog. Results are tagged with a generation number so a slow call
admitted before a state change cannot be misread as a failed probe after it.
A caller hanging up is not charged to the breaker, otherwise impatient clients
could take a healthy provider out of rotation.

*Three timeouts, not one.* Time to headers per attempt (failover trigger),
idle time between stream chunks (a watchdog for stalled upstreams), and a
total deadline. A single whole-request timeout would either kill legitimate
long completions or wait minutes to notice a dead provider.

### 4.8 Rate limiting

*Decision.* Token bucket per tenant in Redis, evaluated by a Lua script,
using Redis's clock.

*Why Lua.* Read-compute-write must be atomic; two replicas doing GET then SET
both spend the last token. *Why Redis's clock.* N replicas have N clocks; a
replica running ahead would mint tokens for everyone. *Why lazy refill.* No
background ticker, no per-tenant timer; state is two numbers.

*If Redis is down.* Each replica falls back to an in-memory bucket of the same
size. The global limit becomes N× too generous, which is better than both
alternatives (reject everything; allow everything).

### 4.9 Kafka and Celery, and delivery semantics

*Why both.* They solve different problems. Kafka is the durable, ordered,
replayable record of what happened: a new scorer can be backfilled by
replaying the topic, and ClickHouse can be rebuilt from it. Celery is a work
queue: per-task retries with backoff, per-scorer concurrency, routing heavy
scorers to their own pool. Using Kafka alone means reimplementing task
retries; using Celery alone means no replay and no ordering.

*Partitioning.* Key = tenant id. A tenant's events are totally ordered (which
the per-session drift scorer needs) and a burst from one tenant backs up one
partition, not all six. The cost is skew: one very large tenant makes a hot
partition. The mitigation, if it came to that, is keying by
`tenant:session`, which keeps per-session order and gives up per-tenant
order.

*Producer side.* The gateway produces with `acks=all` and idempotence, into a
bounded in-memory buffer, without blocking. If the buffer fills because Kafka
is unavailable, events are dropped and counted. Analytics loss is recoverable;
making LLM requests wait on a message broker is not. The security decision
itself is not lost, because it is recorded separately in the audit chain.

*Consumer side.* At-least-once: offsets are committed only after the batch is
in ClickHouse and its tasks are enqueued. Every downstream write is idempotent
on `event_id` (ReplacingMergeTree, a Redis dedupe key per scorer, deterministic
Qdrant point ids). Exactly-once delivery would need a transaction spanning
Kafka, ClickHouse, Redis and Qdrant, which does not exist; idempotent
at-least-once gives the same observable result.

### 4.10 Session drift: closing the loop

A per-request classifier is structurally blind to an attack spread over many
turns. The drift scorer embeds each turn, tracks distance from the session's
opening intent and proximity to known attack exemplars, and folds them into an
exponentially weighted session health score. EMA is the point: one odd turn
does not flip the state; a sustained trend does. The formula, constants and a
20-turn simulation are in [`workers/README.md`](../workers/README.md) and
[`results/drift_sim.md`](results/drift_sim.md).

The result is published as a state (`healthy` / `degraded` / `critical`) in
Redis. On the next request of that session the gateway reads it and either
tightens the synchronous thresholds (`degraded`) or refuses the request
(`critical`). The expensive analysis stays asynchronous; its conclusion is
enforced synchronously at the cost of one `HGET`.

Threat-intelligence exemplars decay with age unless re-confirmed. Feedback
about a detector is asymmetric (false positives get reported, false negatives
do not), so without decay the exemplar set only ever grows more aggressive.

### 4.11 The audit log

*Requirement.* Show an auditor that the record of decisions has not been
altered after the fact.

*Decision.* Per-tenant hash chain in Postgres. Each row stores
`hash = SHA-256(length-prefixed fields ‖ prev_hash)`.

Details that matter:

- **Length-prefixed fields.** Otherwise `("ab","c")` and `("a","bc")` hash
  identically and one record can be swapped for another.
- **Payload stored as the exact bytes hashed.** JSONB reorders keys and
  normalises numbers; a hash recomputed from it would fail for untouched rows.
  A generated JSONB column gives queryability without that risk.
- **Timestamp hashed at microsecond precision,** which is what Postgres keeps.
- **Per-tenant genesis** bound to the tenant id, so a chain cannot be moved
  under another tenant.
- **Prompts are not stored,** only their SHA-256. The log proves which prompt
  a decision was about without becoming a long-retention store of customer
  content.
- **Two records per request:** the decision, written before it is acted on,
  and the completion.

*Concurrency.* Extending a chain is serial by definition. Multiple replicas
append under a transaction-scoped Postgres advisory lock keyed on the tenant,
so tenants do not block each other and the lock cannot leak if a connection
dies.

*Throughput.* Records are group-committed: one transaction, one `COPY`, one
fsync for a batch. In async mode a record is in memory for up to 5 ms before
it is durable. Tenants that cannot accept that window set `audit: sync` and
the request does not proceed until the decision record has committed.

*What a hash chain does not give you, and what was added for it.*

1. *Someone with write access can rewrite the chain from row k to the head
   consistently.* A trigger rejects UPDATE/DELETE/TRUNCATE (stops accidents
   and non-superusers). Beyond that, the log is periodically committed to by a
   **signed tree head**: a Merkle root over the row hashes (the RFC 6962
   construction used by Certificate Transparency) signed with Ed25519. A
   rewrite no longer matches tree heads issued before it.
2. *Verifying a chain means replaying all of it.* The Merkle tree gives
   **inclusion proofs** (this record is entry i of the signed log, shown with
   about log2 n hashes) and **consistency proofs** (the log at size n is the
   log at size m plus appended entries). A customer can hold only tree heads
   and check a single decision, offline, with the public key:
   `auditctl prove -tenant acme -seq 128 | auditctl verify-proof`.
3. *Ed25519 rather than HMAC,* so the party verifying does not hold a secret
   that could also forge a tree head.

The verifier streams rows once, recomputing the chain and the Merkle root
together in O(log n) memory (one subtree root per set bit of the size).
Shipping tree heads off-box to write-once storage is the remaining step and
is described in the threat model.

### 4.12 Observability

- **Traces.** W3C Trace Context end to end, including through Kafka record
  headers and Celery task headers, so the asynchronous scoring of a request
  appears in the same trace as the HTTP call that caused it. Spans carry
  scores and decisions and never prompt text: far more people can read traces
  than may read customer prompts.
- **Metrics.** Histograms with two bucket layouts (milliseconds for
  gateway-added work, seconds for whole LLM calls), because quantiles from
  `histogram_quantile` are only as accurate as the buckets around them. The
  headline metric is `gateway_overhead_seconds`: the latency the gateway is
  itself responsible for. Labels are bounded (tenant, provider); nothing
  user-controlled is a label.
- **Alerts** are on symptoms, with `for:` clauses, and the audit-loss alert
  has none: one lost audit record is an event.

### 4.13 Policy as a pure function, and shadow rollout

The guard is split in two. Collecting **signals** (scores, PII counts,
session state, whether the detector answered) does I/O. **Deciding** is a pure
function `Decide(policy, signals) -> decision`: no I/O, no mutation. Everything
that can block a request is in that one function, tested as a table.

The split pays for itself in one feature: a tenant can attach a **shadow
policy**, a candidate evaluated against the same signals on every request. It
never affects the response; what it would have decided is recorded in the
event, the audit record and a metric. Tightening a threshold stops being a
guess: run the candidate in shadow for a week, read off exactly which real
traffic it would newly block, then promote it. The cost is one extra call to
a pure function; the detector is called once either way (with the union of
checks both policies need).

*Limit.* The shadow policy re-judges signals; it does not change how they are
collected. A candidate that scans additional roles or PII entity types is not
faithfully simulated.

### 4.14 Canary tokens for system-prompt leakage

Classifiers estimate whether a prompt is *trying* to extract the system
prompt. A canary detects whether it *succeeded*. For tenants that enable it,
the gateway prepends a random 64-bit token to the system prompt for that one
request and watches the output for it. No threshold, no false positives.

The token goes at the start of the prompt so that a verbatim dump reaches it
first: in `block` mode the stream is cut before the rest has been sent. It
rides on the same whitespace-boundary stream filter as secrets, so a token
split across chunks is still caught. It is fresh per request, so learning one
token gives an attacker nothing.

*Limit.* A paraphrased or translated leak never reproduces the token. The
canary complements the classifiers and bounds one specific failure; it does
not replace them.

### 4.15 Bulkheads

The rate limiter bounds how fast a tenant may *start* requests. It says
nothing about how many are open, and a streamed completion can be open for
minutes. Each tenant therefore also has a cap on in-flight requests per
replica. Without it, a tenant inside its rate limit can still occupy every
detector slot and upstream connection; with it, saturation of one tenant is a
`429` for that tenant and invisible to the others (tested).

## 5. Failure modes

| Failure | Behaviour | Why |
|---|---|---|
| Detector down or slow | Refuse (default) or pass and mark (`fail_open` tenants) | 4.4 |
| Redis down | Rate limit per replica from memory; sessions treated as healthy; scan cache falls back to in-process LRU; replay protection degrades to the timestamp window | A cache outage must not be a product outage |
| Postgres down | Existing tenant snapshot keeps serving; async audit queues, retries, then drops with a paging alert; `audit: sync` tenants are refused | Auth must survive; regulated tenants must not run unaudited |
| Kafka down | Events dropped and counted after the buffer fills; requests unaffected | 4.9 |
| One provider down | Failover; breaker opens for affected tenants | 4.7 |
| All providers down | `503 upstream_unavailable`, or `429` with `Retry-After` if they are rate limiting | Be honest about which it is |
| Upstream dies mid-stream | In-band error event, no `[DONE]`, breaker charged | 4.7 |
| Client disconnects | Upstream request cancelled | Stop paying for tokens nobody reads |
| Any optional dependency slow or unreachable | `/readyz` is unaffected: it does no I/O and reports dependency state from a background checker | A health check that waits on a dependency turns that dependency's outage into a restart loop (this happened; see INTERVIEW.md) |
| Gateway pod terminated | Readiness fails → pause → stop accepting → drain streams → flush audit and Kafka | No dropped streams or lost records on deploy |
| Scorer crashes mid-task | Task redelivered (`acks_late`); dedupe key makes the rerun a no-op if it had already written | 4.9 |
| ClickHouse down | Dispatcher does not commit offsets; lag grows; Kafka retains | Backpressure lands on the log, which is built for it |

## 6. Scaling

- **Gateway.** Stateless; scale on CPU, and for stream-heavy workloads on open
  connections (a streaming proxy can be saturated on file descriptors and
  memory long before CPU). Slow scale-down, since removing a pod ends its
  streams.
- **Detector.** The bottleneck, and the latency budget. Measured on CPU:
  about 120 ms per short segment for the injection model and about 640 ms for
  the zero-shot NLI check, against under a millisecond for the proxy. The
  gateway's default 800 ms deadline is only met on CPU with gated tiering and
  the cache; `always` mode needs a GPU, and long first-time inputs take
  seconds either way. CPU-bound; scale on CPU. Throughput per replica
  comes from dynamic micro-batching (many requests share a forward pass) and
  the content-hash cache (history re-sent each turn is not re-scanned). The
  jailbreak NLI model costs several times the injection classifier; `gated`
  tiering skips it when the cheap signals are clean.
- **Scorers.** Scale on Kafka lag / queue depth, not CPU (KEDA). Lag is the
  honest signal: it is the staleness of session health. Measured on a laptop
  cluster: three CPU scorer pods drain about 17 tasks/s, while a gateway at
  300 req/s produces about 1,200 tasks/s. This tier is the one to size
  deliberately (GPU scorers, sampling, or fewer scorers per event), and the
  mismatch is the concrete reason it is asynchronous.
- **Kafka.** Six partitions cap dispatcher parallelism at six. Partition count
  is the long-term scaling knob and is awkward to change for keyed topics, so
  it should be set from projected throughput, not current.
- **Postgres.** Audit write volume is two rows per request. Group commit keeps
  it to a few transactions per millisecond-window; partitioning `audit_log` by
  month is the next step at volume.

## 7. Limitations

- Classifiers are English-centric and trained on public attack corpora; novel
  phrasing gets through. The system measures this rather than hiding it.
- The streaming secret filter does not catch whitespace-containing secrets.
- PII created by the model itself is not redacted unless the tenant adds
  `assistant` to `scan_roles`.
- The Anthropic adapter covers text conversations; tool calls are not
  translated.
- The canary catches verbatim system-prompt leaks, not paraphrases.
- Async audit has a millisecond durability window; a retried commit whose
  first attempt actually succeeded can write a batch twice (duplicates are
  valid chain links, visible by repeated `request_id`).
- Token counts come from the upstream; when a provider omits usage on streams
  they are recorded as zero rather than estimated.
