# Test strategy and report

How this system is tested, why each kind of test exists, and what the testing
found. The short version: unit tests tell you the code does what you wrote;
the rest of this document is about finding out whether what you wrote was
right.

## 1. Approach

Testing here is **risk-based**. The system has a few properties whose failure
is expensive, and effort goes there first:

| Risk | Consequence if it fails | Where it is tested hardest |
|---|---|---|
| Unscanned content reaches a model | The product's core promise is broken | Parser round-trip, smuggling tests, fuzzing, mutation testing of the policy engine |
| PII leaves the boundary or is stored | Privacy incident | Vault unit and fuzz tests, end-to-end checks that events and ClickHouse hold no raw PII |
| A dependency outage becomes a product outage | Availability incident | Chaos tests, readiness test with a hung dependency |
| The audit log can be altered or silently loses records | Compliance failure | Chain and Merkle tests, Postgres integration, tamper tests, outage test |
| A request blocks on the asynchronous plane | Latency incident | Kafka-unreachable test, overhead benchmark |
| Producer and consumer disagree about a message | Silent data loss after a deploy | Contract tests with shared golden files |

## 2. Levels

```
                       ▲   chaos / fault injection      scripts/chaos_test.py        9 experiments
                      ╱ ╲  end-to-end verification      scripts/verify_stack.py      Compose, Railway, kind
                     ╱   ╲ load, scaling, soak          loadgen, k8s-scale-test      overhead, HPA, KEDA
                    ╱─────╲
                   ╱ integ. ╲   real Postgres / Kafka; HTTP against fake upstreams and detector
                  ╱───────────╲
                 ╱  contract    ╲   golden files parsed by both sides of each service boundary
                ╱─────────────────╲
               ╱ unit · property ·  ╲  141 Go tests, 3 fuzz targets, ~100 worker tests, ~120 detector tests
              ╱  fuzz · mutation      ╲
             ╱─────────────────────────╲
```

| Level | Tooling | What it is for | Runs in CI |
|---|---|---|---|
| Unit | `go test -race`, `pytest` | Logic of one package with its collaborators faked | yes |
| Property-based | Go tests over random inputs | Invariants that must hold for *every* input (stream filter is fragmentation-invariant; Merkle proofs verify for every size, leaf and prefix) | yes |
| Fuzz | Go native fuzzing | Inputs nobody thought to write: parser never panics, redaction is reversible | yes, time-boxed |
| Mutation | `gremlins` | Tests the tests: inject a bug, see whether anything fails | on demand |
| Contract | Golden JSON in `docs/contracts/` | Go producer and Python consumer agree on the wire format | yes |
| Integration | Real Postgres (always in CI), real Kafka (when available) | Things fakes cannot show: locking, triggers, partitioning, type mapping | Postgres yes |
| Component (HTTP) | In-process gateway, fake detector, scriptable fake upstreams | Whole request path including streaming, failover, shutdown | yes |
| End to end | `verify_stack.py` | Every component saw the traffic: metrics, one cross-service trace, ClickHouse, Qdrant, Grafana | on demand |
| Chaos | `chaos_test.py` | Behaviour when a dependency dies, and recovery without loss | on demand |
| Performance | `loadgen`, `overhead.sh`, `k8s-scale-test.sh` | Added latency, autoscaling, throughput ceilings | on demand |
| Security | Abuse-case tests, fuzzing, threat model review | Smuggling, hostile input, hostile upstream, credential handling | yes |
| Model evaluation | `detector/eval/` | Precision, recall, calibration, robustness on held-out data | on demand |

## 3. Techniques, with an example of each

**Equivalence classes and boundaries.** The policy threshold is inclusive.
`TestThresholdBoundaryIsInclusive` checks a score exactly at the threshold,
just below it, and at the threshold scaled by the degraded-session factor.
Mutation testing showed the original suite never tested the exact boundary:
changing `<` to `<=` broke no test.

**Decision tables.** `TestInspectDecisions` is a table of (policy, session
state, scores, detector availability) → (decision, reason). The policy engine
is a pure function precisely so it can be tested this way.

**State-transition testing.** The circuit breaker has three states and five
transitions; each has a test, plus the illegal ones (a stale result from an
earlier state must not fail a probe).

**Property-based testing.** For any text and any way of cutting it into
fragments, streaming through the output filter gives the same bytes as
filtering it whole. Checked over 2000 random fragmentations and by a fuzzer.

**Fuzzing.** The request parser is fed arbitrary bytes; whatever it accepts
must re-encode to a semantically identical document. About 3 million
executions without a failure.

**Mutation testing.** See section 5.

**Contract testing.** `interaction_event.golden.json` is written from the Go
event type and asserted byte for byte; the same file is parsed by the Python
consumer's model, pushed through the dispatcher's parser and mapped to a
ClickHouse row. A new field must be either modelled or listed as deliberately
ignored, so adding one is a decision on both sides.

**Fault injection.** `TestPublishNeverBlocksWhenKafkaIsUnreachable` points the
producer at a port nothing listens on and publishes 21,000 events: it returns
in under three seconds and drops exactly the 1,000 beyond the buffer.

**Negative and abuse-case testing.** Duplicate JSON keys, text hidden in
unknown content-part types, 20,000-deep nesting, NUL bytes, invalid UTF-8, a
5 MB SSE line, an upstream that returns HTML with a 200, credentials in the
query string.

**Chaos testing.** See section 6.

## 4. Coverage

Statement coverage of the gateway rose from 72.5 % to about 86 % in this
campaign (`go test -coverprofile`, with a Postgres available). Coverage is
used here to find untested code, not as a target: five packages had no tests
at all (configuration, events, migrations, session lookup, telemetry), and
three exported functions turned out to be dead code and were deleted.

What is deliberately not unit-covered: the `main` packages and the Kafka
producer's happy path, which are exercised by the end-to-end and chaos runs
instead.

## 5. Mutation testing

A mutant is a small deliberate bug (`<` becomes `<=`, `+=` becomes `=`, a
condition is negated). If no test fails, either a test is missing or the code
is redundant. Results after acting on the first run
([`results/mutation_testing.txt`](results/mutation_testing.txt)):

| Package | Killed | First run | Now |
|---|---:|---:|---:|
| auth (HMAC signing) | 16 / 16 | 75 % | 100 % |
| oai (request parser) | 28 / 28 | 93 % | 100 % |
| breaker | 64 / 66 | 76 % | 97 % |
| tenant (policy validation) | 30 / 32 | 76 % | 94 % |
| guard (policy, vault, stream filter) | 100 / 112 | 78 % | 89 % |
| audit (chain, Merkle, writer) | 116 / 134 | 83 % | 87 % |

What it found that coverage could not:

- **Untested boundaries in security-relevant comparisons**: the policy
  threshold, the HMAC tolerance window on the past side, the segment cap, the
  stream filter's hold limit. All were correct; none was pinned.
- **An untested failure path**: negating `if err != nil` in the audit writer's
  result handling broke no test. Nothing checked that a failing store is
  reported as a failure.
- **Redundant code**: a counter adjustment in the breaker's `Fail()` could be
  deleted with no observable change, because the transition that follows
  resets the counter anyway. It was removed.
- **Checks never asserted**: nothing verified *which* checks the gateway asks
  the detector for when a policy turns one off.

The remaining survivors are equivalent mutants (for example clamping with `>`
versus `>=` to the same value), timeout constants, and Postgres paths that the
mutation run does not execute.

## 6. Chaos tests

`scripts/chaos_test.py` runs against the Compose stack. Each experiment is
steady state → inject → assert → recover → assert no loss. Results of the last
run are in [`results/chaos_test.txt`](results/chaos_test.txt).

| Experiment | Expected behaviour (from DESIGN.md §5) |
|---|---|
| Stop the detector | Strict tenant refused with 503 within the deadline; fail-open tenant served and marked; gateway stays ready |
| Stop Redis | Requests served; rate limiting continues from the in-memory fallback |
| Stop Kafka | Requests unaffected; events buffered and delivered exactly once after a short outage |
| Stop Postgres for 15 s | Requests served from the tenant snapshot; sync-audit tenant refused; every audit record written after recovery; chain verifies |
| Stop the primary provider | Failover; breaker opens; traffic returns after probes succeed |
| Stop the dispatcher | Kafka holds the backlog; consumed exactly once after restart |
| SIGKILL the scorer mid-task | Unfinished tasks redelivered; no duplicate scores |
| SIGTERM the gateway with streams open | In-flight streams finish |
| SIGKILL the gateway under load | Clean restart; audit chain intact |

## 7. Defects found by testing

Found by the activities above rather than by users. Severity is the impact had
it shipped.

| # | Found by | Defect | Severity | Status |
|---|---|---|---|---|
| 1 | Load test + profiling | Upstream connection not reused: stream body closed before EOF | High (throughput collapse) | Fixed |
| 2 | End-to-end on Kubernetes | `/readyz` waited on optional dependencies; detector outage restarted healthy gateways | High (cascading failure) | Fixed, regression test |
| 3 | End-to-end on Kubernetes | Service-link env var overwrote `DETECTOR_PORT`; detector crash loop | High | Fixed |
| 4 | End-to-end verifier | Workers exported no traces (TLS assumed for plaintext collector) | Medium | Fixed |
| 5 | Live deployment | Worker logs swallowed by Celery's stdout proxy | Medium | Fixed |
| 6 | Live deployment | Celery logged task arguments, which contain prompt text | High (privacy) | Fixed |
| 7 | Chaos test design | Audit writer dropped records after 1 s of store failure | High (compliance) | Fixed, regression test |
| 8 | Abuse-case testing | Text in content parts of unknown type (`input_text`) was not scanned | High (guard bypass) | Fixed, regression test |
| 9 | Kubernetes scaling test | Production KEDA trigger watched the wrong queue name | Medium (no autoscaling) | Fixed |
| 10 | Kubernetes scaling test | Kafka advertised a name unresolvable from another namespace | Medium | Fixed |
| 11 | Compose run | ClickHouse health check used `localhost` (IPv6) | Low | Fixed |
| 12 | Mutation testing | Redundant counter adjustment in the breaker | Low (dead code) | Removed |
| 13 | Coverage review | Three unused exported functions | Low | Removed |
| 14 | Live deployment | Injection classifier flags benign prompts with a labelled prefix ("Q3: ...") | Medium (false positives) | Characterised; see detector results |
| 15 | Railway deployment | Kafka broker fenced under a 512 MB heap | Medium | Fixed (heap, partitions) |

## 8. Running the tests

```bash
make test            # unit + component tests, all three services
make fuzz            # 60 s of fuzzing
make verify          # end-to-end against a running stack
python3 scripts/chaos_test.py            # needs: LLMSEC_VISIBILITY_TIMEOUT_S=20 make up-stub
make k8s-full && make k8s-scale-test     # Kubernetes and autoscaling
LLMSEC_TEST_DATABASE_URL=postgres://... go test ./...        # adds Postgres integration tests
LLMSEC_TEST_KAFKA_BROKERS=localhost:29092 go test ./internal/events/   # adds Kafka integration test
cd gateway/internal/guard && gremlins unleash .              # mutation testing
```

## 9. Known gaps

Stated so nobody assumes otherwise.

- No multi-node or multi-zone test: partitions between replicas, and rate
  limiting across several gateway replicas, are untested.
- Load tests run on one laptop; nothing here is a capacity number for
  production hardware.
- The soak test is minutes, not days: slow leaks would not show.
- Kafka integration and chaos tests are not in CI (they need the full stack).
- Model evaluation uses public datasets the classifier may have seen, and
  synthetic transformations for robustness. No human red-team has attacked it.
- No test of clock skew between gateway replicas for HMAC tolerance, and no
  test of Postgres failover (as opposed to outage).
