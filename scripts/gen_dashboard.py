#!/usr/bin/env python3
"""Generate the Grafana dashboard JSON.

The dashboard is generated rather than hand-edited so that every panel uses
the same datasource, grid maths and quantile expressions, and so a metric
rename is a one-line change that shows up in review as a small diff here plus
a regenerated file.

    python3 scripts/gen_dashboard.py > deploy/compose/grafana/dashboards/llmsec.json
"""
import json

DS = {"type": "prometheus", "uid": "prometheus"}
panels, _id, _y = [], 0, 0


def q(hist, quantile, by="", where=""):
    sel = f"{{{where}}}" if where else ""
    by_le = f"le, {by}" if by else "le"
    return f"histogram_quantile({quantile}, sum by ({by_le}) (rate({hist}_bucket{sel}[$__rate_interval])))"


def row(title):
    global _id, _y
    _id += 1
    panels.append({"id": _id, "type": "row", "title": title, "collapsed": False,
                   "gridPos": {"h": 1, "w": 24, "x": 0, "y": _y}})
    _y += 1


def add(kind, title, targets, x, w, h=8, unit="short", desc="", stack=False, **opts):
    global _id
    _id += 1
    p = {
        "id": _id, "type": kind, "title": title, "description": desc, "datasource": DS,
        "gridPos": {"h": h, "w": w, "x": x, "y": _y},
        "targets": [{"refId": chr(65 + i), "expr": e, "legendFormat": l, "datasource": DS}
                    for i, (e, l) in enumerate(targets)],
        "fieldConfig": {"defaults": {"unit": unit, "custom": {}}, "overrides": []},
        "options": opts,
    }
    if kind == "timeseries":
        p["fieldConfig"]["defaults"]["custom"] = {
            "lineWidth": 1, "fillOpacity": 20 if stack else 5, "showPoints": "never",
            "stacking": {"mode": "normal" if stack else "none"}}
        p["options"] = {"legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]},
                        "tooltip": {"mode": "multi"}, **opts}
    if kind == "stat":
        p["options"] = {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "value", "graphMode": "area", **opts}
    panels.append(p)


def end_row(h=8):
    global _y
    _y += h


T = 'tenant=~"$tenant"'

row("Traffic")
add("stat", "Requests / s", [(f"sum(rate(llmsec_gateway_requests_total{{{T}}}[$__rate_interval]))", "")], 0, 4, 5, "reqps")
add("stat", "Blocked", [(f'sum(rate(llmsec_gateway_requests_total{{{T},decision="block"}}[$__rate_interval])) / clamp_min(sum(rate(llmsec_gateway_requests_total{{{T}}}[$__rate_interval])), 1e-9)', "")], 4, 4, 5, "percentunit",
    "Share of requests refused by policy.")
add("stat", "Gateway overhead p95", [(q("llmsec_gateway_overhead_seconds", 0.95, where=T), "")], 8, 4, 5, "s",
    "Time added before the upstream call: auth, rate limit, guards. The number the gateway is accountable for.")
add("stat", "Open streams", [("sum(llmsec_gateway_active_streams)", "")], 12, 4, 5)
add("stat", "Breakers open", [(f"count(llmsec_gateway_breaker_state{{{T}}} == 2) or vector(0)", "")], 16, 4, 5)
add("stat", "Scoring lag (events)", [("sum(llmsec_dispatcher_lag)", "")], 20, 4, 5,
    desc="How far the asynchronous pipeline is behind. Session health is this stale.")
end_row(5)
add("timeseries", "Requests by decision", [(f"sum by (decision) (rate(llmsec_gateway_requests_total{{{T}}}[$__rate_interval]))", "{{decision}}")], 0, 8, unit="reqps", stack=True)
add("timeseries", "Requests by status", [(f"sum by (status) (rate(llmsec_gateway_requests_total{{{T}}}[$__rate_interval]))", "{{status}}")], 8, 8, unit="reqps", stack=True)
add("timeseries", "Rate limited by tenant", [(f"sum by (tenant) (rate(llmsec_gateway_ratelimited_total{{{T}}}[$__rate_interval]))", "{{tenant}}")], 16, 8, unit="reqps")
end_row()

row("Latency")
add("timeseries", "End-to-end latency", [(q("llmsec_gateway_request_duration_seconds", p, where=T), f"p{int(p*100)}") for p in (0.5, 0.95, 0.99)], 0, 8, unit="s",
    desc="Dominated by the upstream model. Compare with the overhead panel to see the gateway's share.")
add("timeseries", "Gateway overhead", [(q("llmsec_gateway_overhead_seconds", p, where=T), f"p{int(p*100)}") for p in (0.5, 0.95, 0.99)], 8, 8, unit="s")
add("timeseries", "Upstream time to headers p95", [(q("llmsec_gateway_ttfb_seconds", 0.95, by="provider", where=T), "{{provider}}")], 16, 8, unit="s")
end_row()

row("Security")
add("timeseries", "Detections by type and action", [(f"sum by (type, action) (rate(llmsec_gateway_detections_total{{{T}}}[$__rate_interval]))", "{{type}} / {{action}}")], 0, 8, unit="ops", stack=True)
add("timeseries", "Session states (from drift scorer)", [(f"sum by (state) (rate(llmsec_session_state_total{{{T}}}[$__rate_interval]))", "{{state}}")], 8, 8, unit="ops", stack=True,
    desc="Turns scored into each session state. A rise in degraded/critical means multi-turn escalation is being caught.")
add("timeseries", "Async score distribution p95", [(q("llmsec_scorer_score", 0.95, by="scorer"), "{{scorer}}")], 16, 8, unit="none")
end_row()

row("Policy rollout and isolation")
add("timeseries", "Shadow policy: live vs candidate decision", [(f"sum by (live, shadow) (rate(llmsec_gateway_shadow_decisions_total{{{T}}}[$__rate_interval]))", "live={{live}} shadow={{shadow}}")], 0, 8, unit="reqps", stack=True,
    desc="What a tenant's candidate policy would have decided, next to what the live policy did. live=allow shadow=block is traffic the candidate would newly block.")
add("timeseries", "In-flight requests per tenant (bulkhead)", [(f"sum by (tenant) (llmsec_gateway_inflight_requests{{{T}}})", "{{tenant}}")], 8, 8,
    desc="Occupancy of each tenant's concurrency cap.")
add("timeseries", "Bulkhead rejections and prompt-leak detections", [(f"sum by (tenant) (rate(llmsec_gateway_bulkhead_rejected_total{{{T}}}[$__rate_interval]))", "{{tenant}} at cap"), (f'sum by (tenant) (rate(llmsec_gateway_detections_total{{{T},type="prompt_leak"}}[$__rate_interval]))', "{{tenant}} prompt leak")], 16, 8, unit="ops")
end_row()

row("Upstreams and failover")
add("state-timeline", "Circuit breaker state", [(f"max by (tenant, provider) (llmsec_gateway_breaker_state{{{T}}})", "{{tenant}} → {{provider}}")], 0, 12,
    desc="0 closed, 1 half-open, 2 open.")
panels[-1]["fieldConfig"]["defaults"]["mappings"] = [{"type": "value", "options": {
    "0": {"text": "closed", "color": "green"}, "1": {"text": "half-open", "color": "yellow"}, "2": {"text": "open", "color": "red"}}}]
add("timeseries", "Upstream attempts by outcome", [(f"sum by (provider, outcome) (rate(llmsec_gateway_upstream_requests_total{{{T}}}[$__rate_interval]))", "{{provider}} / {{outcome}}")], 12, 12, unit="reqps", stack=True)
end_row()

row("Detector")
add("timeseries", "Check duration p95", [(q("llmsec_detector_check_duration_seconds", 0.95, by="check"), "{{check}}")], 0, 6, unit="s")
add("timeseries", "Batch queue wait p95", [(q("llmsec_detector_queue_wait_seconds", 0.95, by="model"), "{{model}}")], 6, 6, unit="s",
    desc="Time a segment waits for its micro-batch. Rising wait with flat duration means the detector needs more replicas.")
add("timeseries", "Mean batch size", [("sum by (model) (rate(llmsec_detector_batch_size_sum[$__rate_interval])) / sum by (model) (rate(llmsec_detector_batch_size_count[$__rate_interval]))", "{{model}}")], 12, 6)
add("timeseries", "Scan cache hit ratio", [('sum by (check) (rate(llmsec_detector_cache_total{result=~"hit.*"}[$__rate_interval])) / sum by (check) (rate(llmsec_detector_cache_total[$__rate_interval]))', "{{check}}")], 18, 6, unit="percentunit",
    desc="Conversation history is re-sent every turn; hits here are scans that did not have to run again.")
end_row()

row("Asynchronous pipeline")
add("timeseries", "Consumer lag by partition", [("llmsec_dispatcher_lag", "p{{partition}}")], 0, 6)
add("timeseries", "Dispatcher events", [("sum by (result) (rate(llmsec_dispatcher_events_total[$__rate_interval]))", "{{result}}")], 6, 6, unit="ops", stack=True)
add("timeseries", "Scorer duration p95", [(q("llmsec_scorer_duration_seconds", 0.95, by="scorer"), "{{scorer}}")], 12, 6, unit="s")
add("timeseries", "Scorer tasks", [("sum by (scorer, result) (rate(llmsec_scorer_tasks_total[$__rate_interval]))", "{{scorer}} / {{result}}")], 18, 6, unit="ops", stack=True)
end_row()

row("Audit and events")
add("timeseries", "Audit records", [("sum by (result) (rate(llmsec_gateway_audit_records_total[$__rate_interval]))", "{{result}}")], 0, 8, unit="ops", stack=True)
add("timeseries", "Audit group-commit size", [("sum(rate(llmsec_gateway_audit_batch_size_sum[$__rate_interval])) / sum(rate(llmsec_gateway_audit_batch_size_count[$__rate_interval]))", "records per commit")], 8, 8,
    desc="Records written per Postgres transaction. Grows with load: that is group commit absorbing it.")
add("timeseries", "Kafka events", [("sum by (result) (rate(llmsec_gateway_events_total[$__rate_interval]))", "{{result}}"), ("llmsec_gateway_event_queue_depth", "buffered")], 16, 8, unit="ops")
end_row()

print(json.dumps({
    "uid": "llmsec-overview", "title": "LLM Security Gateway", "schemaVersion": 39, "version": 1,
    "tags": ["llmsec"], "timezone": "browser", "refresh": "5s", "time": {"from": "now-15m", "to": "now"},
    "templating": {"list": [{
        "name": "tenant", "label": "Tenant", "type": "query", "datasource": DS,
        "query": {"query": "label_values(llmsec_gateway_requests_total, tenant)", "refId": "tenant"},
        "refresh": 2, "includeAll": True, "multi": True, "allValue": ".*",
        "current": {"selected": True, "text": "All", "value": "$__all"}}]},
    "panels": panels,
}, indent=2))
