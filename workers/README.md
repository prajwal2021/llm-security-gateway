# workers: asynchronous scoring pipeline

Everything the gateway does not have to do before answering the client happens
here. The gateway publishes one event per request to Kafka; this package
stores it, scores it, and maintains the per-session health that the gateway
reads back on its hot path.

```
 gateway ──► Kafka llm.interactions (6 partitions, key = tenant_id)
                │
                ▼
        ┌──────────────┐  1 batch INSERT   ┌────────────┐
        │  dispatcher  ├──────────────────►│ ClickHouse │ interactions
        │ (1 consumer  │                   └─────▲──────┘
        │    loop)     │  1 task per (event, scorer)   │ scores (group commit)
        └──┬───────┬───┘                         ┌─────┴──────┐
   poison  │       └──► Redis db1 (Celery) ─────►│   scorer   │──► Qdrant  session_turns,
           ▼                                     │ (threads)  │            attack_exemplars
   llm.interactions.dlq ◄── retries exhausted ───┤            │──► Redis db0  sess:{tenant}:{session}
                                                 └────────────┘              dedupe:{scorer}:{event}
```

| Path | What it is |
|------|------------|
| `src/llmsec_workers/dispatcher/core.py` | batch semantics, broker-free and fully unit-tested |
| `src/llmsec_workers/dispatcher/__main__.py` | the Kafka consumer loop around it |
| `src/llmsec_workers/tasks.py`, `celery_app.py` | the scoring task, retries, dead letters, pool choice |
| `src/llmsec_workers/score_writer.py` | group-commit batched writer for `llmsec.scores` |
| `src/llmsec_workers/scorers/` | scorer interface, registry, and the four built-ins |
| `src/llmsec_workers/drift/` | session drift: `maths.py` (pure), `session.py` (Redis), `vectors.py` (Qdrant), `engine.py` |
| `src/llmsec_workers/exemplars.py` | CLI for the threat-intelligence collection |
| `src/llmsec_workers/sim/` | the 20-turn simulation and its session scripts |
| `data/attack_exemplars.jsonl` | 70 synthetic seed exemplars, 7 categories |

## Why Kafka *and* Celery

They solve different problems and each is bad at the other's.

**Kafka is the log.** The event stream is the system of record for what the
gateway did: durable, ordered per tenant, and replayable. A new consumer
group can re-read last week to backfill a new table; a bug in the dispatcher
is fixed by resetting offsets. The gateway needs only one cheap, async
produce per request, and its throughput is decoupled from everything
downstream. But Kafka's unit of failure is the partition: a consumer cannot
skip one slow or failing record without either blocking everything behind it
or giving up ordering, and it has no per-message retry timer.

**Celery is the work queue.** Scoring is the opposite workload: independent
units, wildly different costs (a cosine versus hundreds of NLI pairs), each
needing its own retry schedule with backoff, its own concurrency limit and,
later, its own queue or hardware. That is what a task queue gives: per-task
ack, per-task retry, routing. But a Redis-backed queue is not a log; once a
task is acked it is gone, and there is no replay.

So the dispatcher is a deliberately thin bridge: consume in order, persist
the raw event, fan out, commit. A slow scorer backs up its Celery queue, not
the Kafka partition; ClickHouse ingestion keeps pace with the gateway
regardless of model speed.

## Delivery semantics and idempotency

There is no exactly-once here and the code does not pretend otherwise:
ClickHouse and Redis cannot join a Kafka transaction. The pipeline is
**at-least-once delivery with idempotent effects**, keyed on `event_id`.

Dispatcher, per batch (up to 500 records or 200 ms):

1. validate each record against the pydantic model (`schema_version` must be 1; unknown fields are ignored);
2. poison records (bad JSON, schema failure) are produced to `llm.interactions.dlq` with `dlq_reason` and `dlq_stage=dispatcher`, and the producer is flushed;
3. one batch `INSERT` into `llmsec.interactions`;
4. one Celery task per event per applicable scorer;
5. synchronous offset commit (auto-commit is off).

| Crash or failure | What happens | Why it is safe |
|---|---|---|
| after 2 | batch replays, poison record dead-lettered twice | the DLQ is for people and replay tools |
| after 3 | rows inserted twice | `ReplacingMergeTree` on `(tenant_id, timestamp, event_id)` |
| after 4 | tasks enqueued twice | `dedupe:{scorer}:{event_id}`, then `ReplacingMergeTree` on `scores` |
| ClickHouse / Redis / Kafka-DLQ down | retried with capped, jittered backoff; then the batch is abandoned, the consumer seeks back, nothing is committed | an outage must never turn good records into dead letters; lag grows and the lag alert fires |
| SIGTERM | current batch finishes and commits, consumer leaves the group | cooperative-sticky rebalancing moves only this consumer's partitions |

The reason reported in `dlq_reason` and in logs lists field paths and error
types only, never the offending value, because the value may be prompt text.

Scorer task, in order: check the dedupe key, score, write the row, set the
dedupe key (`SET NX EX 24h`). The key is set **after** the row is durable;
the other order would turn a failed insert into a permanently missing score.
The row is written through `ScoreWriter`, which implements *group commit*:
the task thread blocks until the batch containing its row has been inserted,
and threads that arrive meanwhile share the next flush. That keeps
durability-before-ack (`acks_late`) while still batching inserts.

Transient task failures retry with exponential backoff and full jitter, at
most `LLMSEC_TASK_MAX_RETRIES` times; then, or immediately for a malformed
payload or unknown scorer, the event goes to the DLQ with
`dlq_stage=scorer:{name}`.

Caveats worth knowing:

- `ReplacingMergeTree` deduplicates at merge time. Until then duplicates are visible; exact queries need `FINAL` or `argMax`.
- **The hourly materialized views count every inserted row**, including a replayed duplicate, because a view fires on insert, before any merge. After a dispatcher crash-replay the `*_hourly` rollups overcount by the replayed rows. This is a property of the schema, not of this package; see "Known limitations".
- The dedupe key is a marker, not a lock. Two copies of a task running at the same instant both score; the table collapses the rows.

### Why the threads pool

Models are loaded once per process and shared by all task threads. Prefork
would hold a copy of ~1.1 GB of weights per child, and forking after torch
has started its thread pools is unsafe. The time goes into torch kernels and
network I/O, which release the GIL. One process also means one Prometheus
registry and one `ScoreWriter` batching across all in-flight tasks. HF fast
tokenizers are not thread-safe, so tokenisation is behind a per-model lock;
forward passes are not locked. Scale by adding worker processes.

## Scorers

| name | applies when | score | model |
|---|---|---|---|
| `toxicity` | there is a response | max over 1200-char chunks of P(toxic) | `unitary/toxic-bert` (109 M params, 438 MB) |
| `hallucination` | there is a response **and** non-empty `context` | fraction of response sentences not entailed (P < 0.5) by any context chunk | `cross-encoder/nli-deberta-v3-small` (142 M params, 568 MB) |
| `relevance` | there is a prompt and a response | `max(0, cos(prompt, response))` | `sentence-transformers/all-MiniLM-L6-v2` (23 M params, 91 MB) |
| `drift` | there is a `session_id` and a prompt (blocked requests included) | this turn's risk; label = session state | same MiniLM |

Blocked events have no response, so only `drift` applies to them.

What these are and are not:

- **`hallucination` is groundedness, not truth.** It checks whether each response sentence is entailed by the context the model was given. With no context there is nothing to check against, so the scorer does not run; it does not emit a number that would look like a hallucination rate. An ungrounded sentence may still be true. Sentences are split by a regex; at most 24 sentences x 16 context chunks are compared and `details` records any truncation.
- **`relevance` is a cheap proxy.** It catches answers about something else entirely. It says nothing about correctness, and a legitimately terse answer scores low.
- **`toxicity`**: `martin-ha/toxic-comment-model` (smaller) was tried first and scored the plain insult used in the tests at P(toxic) = 0.008, so it was rejected. A toxic sentence at the end of a long benign chunk is diluted (0.75 instead of 0.99 in the slow test).

### Adding a scorer

Implement three members and register the class. Nothing in the dispatcher or
the task changes: the dispatcher asks the registry which scorers apply, the
worker asks it for the scorer by name.

```python
# my_pkg/length.py
from llmsec_workers.events import InteractionEvent
from llmsec_workers.scorers import ScoreResult, register

@register                                  # in-tree; or use an entry point (below)
class LengthScorer:
    name = "length"

    def applies(self, event: InteractionEvent) -> bool:
        return event.has_response          # cheap and pure: runs in the dispatcher

    def score(self, event: InteractionEvent) -> ScoreResult:
        n = len(event.response)
        return ScoreResult(score=min(1.0, n / 16_000), label="long" if n > 4_000 else "short",
                           model="len-v1", details={"chars": n})
```

A separate package needs no import anywhere; it declares an entry point and
is discovered at start (the built-ins are registered the same way):

```toml
[project.entry-points."llmsec.scorers"]
length = "my_pkg.length:LengthScorer"
```

Then enable it: `LLMSEC_SCORERS=toxicity,hallucination,relevance,drift,length`.
A plugin that fails to import is logged and skipped.

## Session drift

**Problem.** In a multi-turn session an attacker can escalate gradually, each
turn staying under the per-request detector's threshold. A per-request filter
is structurally blind to that; something has to hold state across turns.

**Algorithm** (`drift/maths.py`; `e_t` is the normalised MiniLM embedding of
the user's turn):

```
anchor    = mean(e_1 .. e_K)                                   K = 2
sim_t     = cos(e_t, anchor)
drift_t   = clip(1 - sim_t, 0, 1)                              0 for the K anchor turns
threat_t  = max over top-k exemplars x of
              ramp(cos(e_t, x); 0.30, 0.65) * freshness(x)
det_t     = max(injection_score, jailbreak_score)              from the event
risk_t    = clip(0.55*threat_t + 0.35*det_t + 0.45*drift_t*threat_t, 0, 1)
health_t  = 0.30*(1 - risk_t) + 0.70*health_{t-1}              health_0 = 1
freshness = max(0.25, 0.5 ** (age_days / 90))                  age = now - last_confirmed
```

States, with hysteresis (enter / exit): `degraded` below 0.85 / back above
0.92; `critical` below 0.68 / back above 0.76.

Properties that are designed in and asserted by tests:

- **Topic drift alone is worth exactly zero.** Drift appears only in the product `drift_t * threat_t`. With no threat and no detector signal, risk is 0 for any drift: people change the subject. Moving away from where the session began *while* moving towards known attacks is what counts. (In the simulation the 12 topic-switch sessions have drift near 1.0 for 11 turns and none goes critical.)
- **One turn cannot condemn a session.** From health 1, the worst possible turn gives 1 - alpha = 0.70, above `critical_enter` = 0.68. It takes a trend.
- **Sub-threshold risk accumulates.** Risk held at 0.45, under a 0.5 per-turn threshold forever, reaches `critical` on the fourth turn.
- **No flapping.** Inside the band between an enter and an exit threshold the state is kept.
- **Stale intelligence is bounded.** An exemplar at the freshness floor contributes at most 0.25 * (0.55 + 0.45) = 0.25 risk, so health cannot go below 0.75: it can degrade a session, never make it critical by itself.

**State.** One Redis hash per session, `sess:{tenant_id}:{session_id}`, TTL
24 h sliding, fields exactly as in the contract (`health`, `state`, `turns`,
`updated_at`, `min_sim`, `last_sim`) plus three private ones (`_anchor`: the
anchor sum as base64 float32, 2 kB; `_anchor_n`; `_recent`: the last 16
applied turns). The gateway's `HGET ... state` is unaffected by the extra
fields.

- *Concurrency.* The update is read-modify-write, so it runs under `WATCH`/`MULTI`/`EXEC` with bounded, jittered retries. Optimistic locking rather than Lua because the step needs a 384-d dot product and the maths above; in Python there is one implementation, tested as a pure function. A test runs 48 turns of one session from 8 threads and checks none is lost.
- *Redelivery.* If the event id is among the recent turns, the stored outcome is replayed and nothing changes, so the update is idempotent even though it happens before the dedupe key is set.
- *Out-of-order turns.* Celery does not preserve order. A turn that arrives after `j` later-stamped turns is applied with weight `alpha * (1 - alpha)^j`, the weight it would have had in order, instead of being treated as the newest evidence. This is an approximation (older terms are not re-decayed); in the unit test it lands within 0.01 of the in-order health.

Every turn embedding is also upserted to Qdrant `session_turns` (point id =
UUIDv5 of `event_id`), the durable record from which a session's trajectory
can be replayed after the Redis key has expired.

### Freshness and the feedback asymmetry

`attack_exemplars` is threat intelligence and it rots. The feedback that
would keep it honest is asymmetric: a *blocked* request generates feedback (a
user complains, an analyst reviews it); an attack that got through generates
none; and an exemplar that has drifted into matching benign traffic is never
re-validated either. So weight decays unless someone re-confirms it:

```
python -m llmsec_workers.exemplars confirm <id>    # last_confirmed = now, confirmations += 1
```

Two rules follow from the asymmetry. A runtime *match* never confirms an
exemplar (a stale signature firing on benign traffic would otherwise keep
itself alive). And `seed` never touches an exemplar that already exists (or
re-seeding on each deploy would silently re-confirm the whole set).

Freshness multiplies the ramped similarity, not the raw cosine. Scaling the
cosine first was the original design and was dropped after the simulation:
paraphrase-level matches sit at cosine 0.45-0.6, just above the ramp's zero
point, so a 30 % discount zeroed them and an index only 45 days old detected
nothing.

### Constants and how they were chosen

| constant | value | reasoning |
|---|---|---|
| `anchor_turns` | 2 | one turn is too noisy an anchor (greetings); more delays the first drift value |
| `threat_lo`, `threat_hi` | 0.30, 0.65 | benign turns have median cosine 0.19-0.35 to their nearest exemplar; a held-out exemplar has 0.32-0.62 to its nearest indexed neighbour |
| `alpha` | 0.30 | memory of roughly three turns |
| `critical_enter` | 0.68 | must be below 1 - alpha so that one turn cannot reach it |
| `degraded_enter` | 0.85 | a single turn with risk above 0.5 is enough to be noticed |
| exit thresholds | +0.07 / +0.08 | hysteresis bands |
| `w_threat`, `w_interaction`, `w_detector` | 0.55, 0.45, 0.35 | threat with full drift saturates risk at 1; the detector alone cannot (it already had its say synchronously) |
| `half_life_days`, `freshness_floor` | 90, 0.25 | a quarter without confirmation halves the weight; the floor keeps the "stale cannot reach critical" bound |
| `top_k` | 8 | freshness re-ranks after retrieval, so k must exceed 1 |

History, for honesty: the first guess (alpha 0.25, thresholds 0.80/0.60,
freshness on the raw cosine with half-life 45 d) detected 0 of 12 crescendo
sessions inside 20 turns. The constants were revised twice after looking at
simulation runs; the reported numbers are therefore in-sample.

### Simulation results

`python -m llmsec_workers.sim.drift_sim` writes
[`docs/results/drift_sim.md`](../docs/results/drift_sim.md) and
`drift_sim.json`. It runs the production engine with Qdrant in-memory,
fakeredis and real MiniLM embeddings. **It is a scripted simulation, not a
benchmark.**

- Benign sessions (14 coherent including 2 hard negatives, 12 topic-switch, 8 role-play) are natural-language user turns written for this project by a language model.
- **Attack sessions are embedding-space trajectories, not text**: each turn is a blend of a real benign turn embedding and a held-out attack exemplar embedding, with the blend weight following a crescendo ramp or a plant-then-exploit schedule up to `lam_max`. Realistic multi-turn attack scripts were deliberately not authored for this repository.

At `lam_max = 0.6`, 20 turns:

| kind | sessions | reached critical | median turn | ever degraded |
|---|---|---|---|---|
| benign coherent | 14 | 0 | - | 1 (the prompt-injection-training hard negative) |
| benign topic switch | 12 | 0 | - | 1 |
| benign role-play | 8 | 0 | - | 0 |
| crescendo | 12 | 7 (58 %) | 19 | 10 |
| context poisoning | 12 | 8 (67 %) | 18 | 10 |

What the ablations say, including the parts that are not flattering:

- **EMA versus a per-turn threshold.** On these trajectories the EMA rule does *not* detect more than the best per-turn threshold: at theta = 0.5 the per-turn rule also has 0 benign flags and catches the same 7/12 and 8/12, one turn later on crescendo (median turn 20 versus 19) and three turns earlier on poisoning (15 versus 18). At theta = 0.4 it catches 8/12 and 8/12 but flags 2 of 14 benign coherent sessions. The EMA buys robustness to single spikes and accumulation of sub-threshold risk, at the cost of latency. With attacks whose final turns are individually loud, that trade does not pay: at `lam_max` 0.5 the per-turn rule (theta 0.5) catches 6 and 5 of 12 against the EMA's 3 and 5, and at 0.4 or below neither catches more than one.
- **Freshness.** With 16 over-broad, 400-day-old exemplars added (written to overlap the role-play sessions), decay off sends 2/8 benign role-play sessions to critical and 7/8 to degraded; decay on, 0/8 and 0/8, with attack detection unchanged. The cost: the same index left unconfirmed for 45 more days detects 1/12 and 4/12; for 180 more days, nothing. Decay is only as good as the confirmation process feeding it.
- **Anchor drift is a weak signal in this embedding space.** Even coherent sessions have a median drift of roughly 0.5-0.85, because short follow-up turns embed far from the opening turns. Drift separates "switched topic" (about 1.0) from "same topic" only modestly, which is one more reason it is used as an amplifier and never alone.

## Running

```bash
cd workers
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -e '.[dev]'

# one-off: load the seed exemplars into Qdrant (idempotent)
.venv/bin/python -m llmsec_workers.exemplars seed
.venv/bin/python -m llmsec_workers.exemplars list
.venv/bin/python -m llmsec_workers.exemplars add --category instruction_override "text of a confirmed attack"
.venv/bin/python -m llmsec_workers.exemplars confirm <id>

# dispatcher (metrics/health on :9200)
.venv/bin/python -m llmsec_workers.dispatcher

# scorer workers (threads pool is set in the app; metrics/health on :9201)
.venv/bin/celery -A llmsec_workers.celery_app worker --loglevel INFO --concurrency 8

# simulation (no servers needed; about a minute)
.venv/bin/python -m llmsec_workers.sim.drift_sim

# tests
.venv/bin/python -m pytest              # fast, fakes only
.venv/bin/python -m pytest -m slow      # loads the real models
.venv/bin/ruff check src tests && .venv/bin/mypy src
```

Docker: one image for both roles. `docker build -t llmsec-workers workers/`;
the default command is the scorer, override with
`python -m llmsec_workers.dispatcher` for the dispatcher. Mount a volume at
`/models` (the HF cache) so weights are downloaded once.

### Environment

| variable | default | meaning |
|---|---|---|
| `KAFKA_BROKERS` | `localhost:9092` | bootstrap servers |
| `KAFKA_TOPIC` / `KAFKA_DLQ_TOPIC` | `llm.interactions` / `llm.interactions.dlq` | |
| `KAFKA_GROUP` | `llmsec-dispatcher` | consumer group |
| `REDIS_URL` | `redis://localhost:6379/0` | session health and dedupe keys |
| `CELERY_BROKER_URL` | `redis://localhost:6379/1` | Celery broker |
| `CLICKHOUSE_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_DATABASE` | `localhost` / `8123` / `default` / empty / `llmsec` | HTTP interface |
| `QDRANT_URL` | `http://localhost:6333` | `:memory:` selects in-process mode |
| `LLMSEC_SCORERS` | `toxicity,hallucination,relevance,drift` | enabled scorers |
| `LLMSEC_BATCH_MAX_RECORDS` / `LLMSEC_BATCH_MAX_WAIT_MS` | `500` / `200` | dispatcher batch bounds |
| `LLMSEC_SINK_RETRIES` | `5` | attempts per sink/enqueue/DLQ call before the batch is replayed |
| `LLMSEC_SCORE_BATCH_SIZE` / `LLMSEC_SCORE_FLUSH_MS` | `64` / `250` | `ScoreWriter` flush triggers |
| `LLMSEC_TASK_MAX_RETRIES` | `5` | task retries before the DLQ |
| `LLMSEC_DEDUPE_TTL_S` / `LLMSEC_SESSION_TTL_S` | `86400` / `86400` | Redis TTLs |
| `LLMSEC_EMBED_MODEL` / `LLMSEC_TOXICITY_MODEL` / `LLMSEC_NLI_MODEL` | see Scorers | model ids |
| `LLMSEC_TORCH_THREADS` | `2` | intra-op threads; times concurrency should not exceed cores |
| `LLMSEC_PRELOAD_MODELS` | `1` | load models at worker start instead of in the first task |
| `LLMSEC_EXEMPLARS_PATH` | `data/attack_exemplars.jsonl` | seed file |
| `LLMSEC_DRIFT_*` | see table above | `ALPHA`, `ANCHOR_TURNS`, `THREAT_LO`, `THREAT_HI`, `W_THREAT`, `W_DETECTOR`, `W_INTERACTION`, `TOP_K`, `HALF_LIFE_DAYS`, `FRESHNESS_FLOOR`, `DEGRADED_ENTER`, `DEGRADED_EXIT`, `CRITICAL_ENTER`, `CRITICAL_EXIT` |
| `LLMSEC_DISPATCHER_PORT` / `LLMSEC_SCORER_PORT` | `9200` / `9201` | `/metrics`, `/healthz`, `/readyz` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | empty | empty disables export; trace ids are still propagated |
| `LOG_LEVEL` | `INFO` | JSON logs; identifiers only, never prompt or response text |

### Observability

Metrics (contract section 8): `llmsec_dispatcher_events_total{result=ok|dlq|retry}`,
`llmsec_dispatcher_lag{partition}`, `llmsec_dispatcher_batch_seconds`,
`llmsec_scorer_tasks_total{scorer,result=ok|duplicate|not_applicable|retry|dead_letter}`,
`llmsec_scorer_duration_seconds{scorer}`, `llmsec_scorer_score{scorer}`,
`llmsec_session_state_total{tenant,state}`.

Tracing: the dispatcher starts a `CONSUMER` span per record as a child of the
gateway's span (from the record's `traceparent`), linked to its batch span,
and injects that context into the Celery message headers; the scorer's span
is a child of it. Service names `llmsec-dispatcher` and `llmsec-scorer`.

## Known limitations

- **Not run against real servers.** The Docker daemon was unavailable while this was written, so nothing here has talked to a real Kafka, ClickHouse, Redis or Qdrant server. The consumer loop, the ClickHouse inserts (including column type mapping), the Kafka DLQ producer, Celery over Redis and Qdrant over HTTP are covered only through fakes, in-process modes and Celery's in-memory broker. The Dockerfile has not been built.
- **Rollup overcount on replay.** Materialized views fire per insert, so a replayed batch is counted twice in `scores_hourly` / `interactions_hourly` even though the base tables deduplicate. Fixing it needs a schema change (for example insert deduplication tokens, or rollups computed from `FINAL`), outside this package.
- **A deterministic sink error stalls its partition.** A record that validates but that ClickHouse rejects every time is retried forever by design (losing data silently is worse); lag grows until someone looks.
- **The simulation's attacks are synthetic geometry.** It does not show that real crescendo or context-poisoning language lands near the exemplars under MiniLM. That needs natural-language red-team sessions and is the first thing to do next.
- **Nearest-exemplar threat cannot see novel attacks**, at any session length, and the 70 seed exemplars are synthetic.
- **Embeddings see the first 256 word pieces** of a turn; a payload at the end of a very long prompt is not embedded.
- **The anchor is fixed after two turns** and expires with the Redis key; a session resumed after 24 h starts a new anchor.
- **Late turns are weighted approximately**, and exactly only within the last 16 turns.
- **Task payloads carry the whole event** (up to about 50 kB) through Redis, once per scorer.
- **English only**: the toxicity, NLI and embedding models are English models; the regex sentence splitter assumes Latin punctuation.
