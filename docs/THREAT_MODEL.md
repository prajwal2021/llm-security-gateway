# Threat model

A security product that has not written down what it defends against, and what
it does not, is making claims it cannot check. This is that list.

## Assets

| Asset | Why it matters |
|---|---|
| Customer prompts and responses | May contain PII, secrets, proprietary data |
| Upstream provider API keys | Direct financial exposure; held by the gateway |
| Tenant API keys and signing secrets | Authenticate customers |
| Security policy | Weakening it silently disables protection |
| Audit log | Evidence; worthless if it can be edited |
| The downstream application's integrity | The reason prompt injection matters at all |

## Trust boundaries

```
 untrusted          │ trusted (cluster)                  │ third party
                    │                                    │
 client ──TLS──▶ ingress ─▶ gateway ─▶ detector          │
                    │          │  ├──▶ redis / postgres  │
                    │          │  └──▶ kafka ─▶ workers  │
                    │          └────────────TLS──────────┼─▶ LLM provider
```

Everything in a request body is attacker-controlled. So is everything in a
model response: the model is a confused deputy that will repeat what it was
given.

## Threats and mitigations

### Against the applications behind the gateway

| Threat | Mitigation | Residual risk |
|---|---|---|
| Direct prompt injection | DeBERTa classifier + heuristics; per-tenant threshold; block or flag | Novel phrasing and non-English evade classifiers. Measured in `results/detector_eval.md` |
| Jailbreak / role-play bypass | Zero-shot NLI classifier | Same as above |
| Indirect injection via tool output or retrieved documents | `tool` messages are scanned like user messages | Content the application concatenates into a `system` message is treated as trusted; the application must not put untrusted text there |
| Multi-turn escalation, each turn below threshold | Session health EMA from the drift scorer feeds back as tightened thresholds or suspension | Detection lags by the pipeline's delay (visible as consumer lag). An attacker can rotate session ids; mitigation is binding session ids to authenticated end users upstream of the gateway |
| System prompt extraction | Per-request canary token at the top of the system prompt; the response stream is cut (or flagged) when it appears | Paraphrased or translated leaks do not reproduce the token |
| Long-input evasion (bury the attack in 50 pages) | Sliding 512-token windows, head and tail prioritised, max over windows | Windows are capped; the middle of an extremely long document is sampled |
| Detector denial of service to force fail-open | Fail closed by default; bounded batch queue sheds load with 503; body size limit; rate limit ahead of the detector | A tenant that chose `fail_open` accepts this risk; such passes are marked and alerted |

### Data leaving the boundary

| Threat | Mitigation | Residual risk |
|---|---|---|
| PII sent to the provider | Presidio spans → placeholders before forwarding; literal second pass over unscanned roles | Recogniser recall is not 100 %. Context can re-identify ("the CEO of Acme") |
| PII in telemetry | Events and ClickHouse carry redacted text only; spans and logs carry no prompt text; audit log carries a hash | With `pii.action = flag` or `off` the tenant has chosen to forward raw text, and events contain it |
| Secrets in model output | Regex masking on the response path, streaming-safe | Pattern-based: unknown formats and whitespace-containing secrets pass |
| PII vault theft | There is no vault. The mapping exists only in request memory | A memory dump of a running gateway exposes in-flight requests |

### Against the gateway itself

| Threat | Mitigation | Residual risk |
|---|---|---|
| Stolen tenant API key | Keys stored as SHA-256 only; optional HMAC request signing with timestamp and replay cache; per-tenant rate limit | Without signing, a stolen key is usable until rotated |
| Request tampering / replay | Signature covers timestamp and body; ±5 min window; each signature accepted once | Replay protection degrades to the time window if Redis is down |
| Timing side channel on key or MAC comparison | Keys looked up by hash; MACs compared with `hmac.Equal` | — |
| Credential enumeration via error messages | Every auth failure returns the same body; the reason is only in metrics and logs | — |
| Cross-tenant interference | Per-tenant rate limits, per-tenant concurrency caps (bulkhead), per-tenant breakers, per-tenant Kafka partition key, per-tenant audit chain | Detector and scorer pools are shared; a tenant within its rate limit can still consume a disproportionate share with very long prompts. Mitigation: token-based (not request-based) limits |
| Resource exhaustion by slow clients or stalled upstreams | Read timeout; upstream idle watchdog; total deadline; upstream cancelled on client disconnect; bounded buffers everywhere | — |
| Request smuggling of unknown fields | Unknown fields are passed through unchanged by design. The gateway inspects message text, not parameters | A provider feature that takes instructions outside `messages` would bypass scanning; providers must be reviewed when added |
| Upstream key exfiltration | Keys only in environment variables from a Secret, never in config, logs, traces or error bodies; upstream error bodies are relayed, upstream headers are not | A compromised gateway process holds the keys. Mitigation: short-lived keys, per-tenant keys |
| Lateral movement from a compromised pod | Default-deny NetworkPolicy; detector reachable only from the gateway; non-root, read-only root filesystem, all capabilities dropped, no service-account token; distroless image without a shell | Egress is not restricted in the base manifests |

### Against the audit log

| Threat | Mitigation | Residual risk |
|---|---|---|
| Edit or delete a row | Hash chain: verification fails at the altered row or its successor | — |
| Delete the most recent rows | `audit_heads` disagrees with the verified chain; signed tree heads reference missing rows | If the head row and all later tree heads are also removed, rows after the last surviving tree head can be cut undetected |
| Rewrite the chain consistently from row k | Signed Merkle tree heads issued before the rewrite no longer match; a consistency proof between two tree heads fails | An attacker who also holds the signing key can re-sign. The key must live outside the database, and tree heads should be exported to write-once storage |
| Operator shows a customer a doctored view of one record | Offline inclusion proof against a signed tree head, verified with the public key only | The customer must have obtained the tree head independently of the operator |
| Accidental UPDATE/DELETE by an application bug or operator | Trigger rejects UPDATE, DELETE, TRUNCATE; the gateway role needs only INSERT and SELECT | A superuser can drop the trigger (and is then caught by the chain) |
| Gateway crash before an async record is durable | `audit: sync` for tenants that need zero loss; otherwise a ≤5 ms window, bounded queue, paging alert on any loss | Async mode can lose the final milliseconds on SIGKILL |

## Explicitly out of scope

- Harmful content that is not an attack on the application (the upstream
  provider's own moderation covers that; the toxicity scorer here is
  monitoring, not enforcement).
- Model extraction, training-data extraction and membership inference.
- Compromise of the upstream provider.
- Attackers with cluster-admin or Postgres superuser *and* the audit signing
  key, where tree heads have not been exported.
