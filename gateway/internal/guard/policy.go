package guard

import (
	"context"
	"fmt"
	"sort"

	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// Decisions, ordered by severity.
const (
	DecisionAllow  = "allow"
	DecisionRedact = "redact"
	DecisionFlag   = "flag"
	DecisionBlock  = "block"
)

// Block reasons. These are stable strings: they appear in API errors, events,
// the audit log and metric labels.
const (
	ReasonInjection       = "prompt_injection"
	ReasonJailbreak       = "jailbreak"
	ReasonPII             = "pii_not_allowed"
	ReasonSessionCritical = "session_critical"
	ReasonDetectorDown    = "detector_unavailable"
)

// Session states published by the asynchronous drift scorer.
const (
	SessionHealthy  = "healthy"
	SessionDegraded = "degraded"
	SessionCritical = "critical"
)

// Signals are the facts the guard collected about a request. They are the
// only input to a policy decision, which keeps "what did we observe" separate
// from "what do we do about it": the same signals can be judged by the live
// policy and by a candidate policy at no extra cost.
type Signals struct {
	InjectionScore float64
	JailbreakScore float64
	// RiskScore is the detector's fused score (max over segments, 0 when the
	// detector sent none). Decide does not read it: it is exported as a metric
	// and a span attribute so a threshold can be chosen from real traffic
	// before any policy is allowed to act on it.
	RiskScore     float64
	Heuristics    []string
	PIICounts     map[string]int // entity type -> occurrences detected
	SessionState  string
	DetectorError bool
}

func (s Signals) piiTotal() int {
	n := 0
	for _, c := range s.PIICounts {
		n += c
	}
	return n
}

// Decide applies a policy to signals. It is a pure function: no I/O, no
// mutation, same answer every time. Everything that can block a request is
// in these few lines, which is what makes the policy engine testable as a
// table and auditable by reading.
//
// Order of evaluation, most severe first: session state, detector
// availability, injection, jailbreak, PII. The first blocking condition wins
// and is the reported reason, so a blocked request has exactly one cause.
func Decide(p tenant.Policy, s Signals) (decision, reason string, flags []string) {
	if s.SessionState == SessionCritical {
		switch p.Session.CriticalAction {
		case tenant.ActionBlock:
			return DecisionBlock, ReasonSessionCritical, nil
		case tenant.ActionFlag:
			flags = append(flags, ReasonSessionCritical)
		}
	}
	if s.DetectorError {
		// Fail closed: an attacker who can slow the detector down (a very long
		// prompt, a flood) must not thereby switch the guard off. Fail open is
		// available for tenants who value availability over that guarantee.
		if p.OnDetectorError == tenant.FailClosed {
			return DecisionBlock, ReasonDetectorDown, flags
		}
		return DecisionFlag, "", append(flags, ReasonDetectorDown)
	}

	// A degraded session lowers the bar. The asynchronous scorer cannot stop
	// the request that reveals a slow attack, but it can make the next request
	// in that session harder to get through.
	factor := 1.0
	if s.SessionState == SessionDegraded || s.SessionState == SessionCritical {
		factor = p.Session.DegradedFactor
	}
	for _, c := range []struct {
		policy tenant.CheckPolicy
		score  float64
		reason string
	}{
		{p.Injection, s.InjectionScore, ReasonInjection},
		{p.Jailbreak, s.JailbreakScore, ReasonJailbreak},
	} {
		if c.policy.Action == tenant.ActionOff || c.score < c.policy.Threshold*factor {
			continue
		}
		if c.policy.Action == tenant.ActionBlock {
			return DecisionBlock, c.reason, flags
		}
		flags = append(flags, c.reason)
	}

	redact := false
	if s.piiTotal() > 0 {
		switch p.PII.Action {
		case tenant.ActionBlock:
			return DecisionBlock, ReasonPII, flags
		case tenant.ActionFlag:
			flags = append(flags, "pii")
		case tenant.ActionRedact:
			redact = true
		}
	}
	switch {
	case len(flags) > 0:
		return DecisionFlag, "", flags
	case redact:
		return DecisionRedact, "", nil
	default:
		return DecisionAllow, "", nil
	}
}

// ShadowVerdict is what a candidate policy would have decided.
type ShadowVerdict struct {
	Decision      string `json:"decision"`
	Reason        string `json:"reason,omitempty"`
	PolicyVersion string `json:"policy_version"`
}

// Verdict is the outcome of the input guard.
type Verdict struct {
	Signals
	Decision string
	Reason   string
	Flags    []string       // checks that fired with action=flag
	Vault    *Vault         // non-nil when PII was redacted
	Shadow   *ShadowVerdict // non-nil when the tenant has a shadow policy
}

// Blocked reports whether the request must not reach an upstream.
func (v *Verdict) Blocked() bool { return v.Decision == DecisionBlock }

// Inspect runs the input guard over a request and, when the live policy says
// so, rewrites the request's messages in place with PII redacted.
func Inspect(ctx context.Context, sc Scanner, t *tenant.Tenant, req *oai.ChatRequest, requestID, sessionState string) *Verdict {
	p := t.Policy
	v := &Verdict{Signals: Signals{SessionState: sessionState, PIICounts: map[string]int{}}}
	finish := func() *Verdict {
		v.Decision, v.Reason, v.Flags = Decide(p, v.Signals)
		if t.Shadow != nil {
			d, r, _ := Decide(*t.Shadow, v.Signals)
			v.Shadow = &ShadowVerdict{Decision: d, Reason: r, PolicyVersion: t.ShadowVersion}
		}
		return v
	}

	// A suspended session is refused before the detector is called: it must
	// not be able to spend shared detector capacity.
	if sessionState == SessionCritical && p.Session.CriticalAction == tenant.ActionBlock {
		return finish()
	}

	// The detector is asked for the union of what the live and the shadow
	// policy need, so the shadow decision is made from real scores. Both
	// policies see the same scanned content (the live policy's roles and PII
	// options); a shadow policy changes how signals are judged, not how they
	// are collected.
	checks := requestedChecks(p)
	if t.Shadow != nil {
		checks = union(checks, requestedChecks(*t.Shadow))
	}
	segs, owners := segments(p, req)
	if len(checks) == 0 || len(segs) == 0 {
		return finish()
	}

	resp, err := sc.Scan(ctx, &ScanRequest{
		RequestID: requestID,
		TenantID:  t.ID,
		Direction: "input",
		Checks:    checks,
		Segments:  segs,
		PII:       PIIOptions{Entities: p.PII.Entities, Language: "en", MinScore: p.PII.MinScore},
	})
	if err != nil {
		v.DetectorError = true
		return finish()
	}

	heur := map[string]struct{}{}
	for _, r := range resp.Results {
		if r.Injection != nil && r.Injection.Score > v.InjectionScore {
			v.InjectionScore = r.Injection.Score
		}
		if r.Jailbreak != nil && r.Jailbreak.Score > v.JailbreakScore {
			v.JailbreakScore = r.Jailbreak.Score
		}
		if r.Risk != nil && r.Risk.Score > v.RiskScore {
			v.RiskScore = r.Risk.Score
		}
		for _, h := range r.Heuristics {
			heur[h] = struct{}{}
		}
		if r.PII != nil {
			for _, e := range r.PII.Entities {
				v.PIICounts[e.Type]++
			}
		}
	}
	for h := range heur {
		v.Heuristics = append(v.Heuristics, h)
	}
	sort.Strings(v.Heuristics)

	finish()
	// Redaction is the one decision with a side effect on the request. It is
	// applied only when the live decision lets the request through with PII
	// present and the live policy's action is redact.
	if !v.Blocked() && p.PII.Action == tenant.ActionRedact && v.piiTotal() > 0 {
		v.Vault = redact(req, resp, owners)
		v.PIICounts = v.Vault.Counts()
	}
	return v
}

// redact rewrites the request's messages with PII replaced by placeholders.
func redact(req *oai.ChatRequest, resp *ScanResponse, owners []segOwner) *Vault {
	vault := NewVault()
	texts := make([][]string, len(req.Messages))
	for i := range req.Messages {
		texts[i] = req.Messages[i].Texts()
	}
	// Pass 1: scanned segments, using the detector's spans.
	for i, r := range resp.Results {
		if r.PII == nil || len(r.PII.Entities) == 0 {
			continue
		}
		o := owners[i]
		texts[o.msg][o.part] = vault.Redact(texts[o.msg][o.part], r.PII.Entities)
	}
	// Pass 2: every message, by literal value, so unscanned roles cannot
	// carry the same value upstream. See Vault.ReplaceKnown.
	for i := range req.Messages {
		for j := range texts[i] {
			texts[i][j] = vault.ReplaceKnown(texts[i][j])
		}
		req.Messages[i].SetTexts(texts[i])
	}
	return vault
}

func union(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, x := range b {
		found := false
		for _, y := range out {
			found = found || x == y
		}
		if !found {
			out = append(out, x)
		}
	}
	return out
}

func requestedChecks(p tenant.Policy) []string {
	var c []string
	if p.Injection.Action != tenant.ActionOff {
		c = append(c, "injection")
	}
	if p.Jailbreak.Action != tenant.ActionOff {
		c = append(c, "jailbreak")
	}
	if p.PII.Action != tenant.ActionOff {
		c = append(c, "pii")
	}
	return c
}

type segOwner struct{ msg, part int }

// maxSegments mirrors the detector's request limit. When a conversation has
// more scannable pieces than that, the most recent ones are kept: new content
// arrives at the end, and the detector has already seen (and cached) the rest
// on earlier turns.
const maxSegments = 64

func segments(p tenant.Policy, req *oai.ChatRequest) ([]Segment, []segOwner) {
	var segs []Segment
	var owners []segOwner
	for i := range req.Messages {
		m := &req.Messages[i]
		if !p.ScansRole(m.Role) {
			continue
		}
		for j, text := range m.Texts() {
			if text == "" {
				continue
			}
			segs = append(segs, Segment{ID: fmt.Sprintf("m%d.%d", i, j), Role: m.Role, Text: text})
			owners = append(owners, segOwner{i, j})
		}
	}
	if len(segs) > maxSegments {
		segs = segs[len(segs)-maxSegments:]
		owners = owners[len(owners)-maxSegments:]
	}
	return segs, owners
}
