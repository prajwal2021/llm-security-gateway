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

// Verdict is the outcome of the input guard.
type Verdict struct {
	Decision       string
	Reason         string
	InjectionScore float64
	JailbreakScore float64
	Heuristics     []string
	PIICounts      map[string]int
	SessionState   string
	DetectorError  bool
	Flags          []string // checks that fired with action=flag
	Vault          *Vault   // non-nil when PII was redacted
}

// Blocked reports whether the request must not reach an upstream.
func (v *Verdict) Blocked() bool { return v.Decision == DecisionBlock }

// Inspect runs the input guard over a request and, when policy says so,
// rewrites the request's messages in place with PII redacted.
//
// Order of evaluation, most severe first: session state, detector
// availability, injection, jailbreak, PII. The first blocking condition wins
// and is the reported reason, so a blocked request has exactly one cause.
func Inspect(ctx context.Context, sc Scanner, t *tenant.Tenant, req *oai.ChatRequest, requestID, sessionState string) *Verdict {
	p := t.Policy
	v := &Verdict{Decision: DecisionAllow, SessionState: sessionState, PIICounts: map[string]int{}}

	if sessionState == SessionCritical {
		switch p.Session.CriticalAction {
		case tenant.ActionBlock:
			v.Decision, v.Reason = DecisionBlock, ReasonSessionCritical
			return v
		case tenant.ActionFlag:
			v.Flags = append(v.Flags, ReasonSessionCritical)
		}
	}

	checks := requestedChecks(p)
	segs, owners := segments(t, req)
	if len(checks) == 0 || len(segs) == 0 {
		v.settle()
		return v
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
		// Fail closed: an attacker who can slow the detector down (a very long
		// prompt, a flood) must not thereby switch the guard off. Fail open is
		// available for tenants who value availability over that guarantee.
		if p.OnDetectorError == tenant.FailClosed {
			v.Decision, v.Reason = DecisionBlock, ReasonDetectorDown
			return v
		}
		v.Flags = append(v.Flags, ReasonDetectorDown)
		v.settle()
		return v
	}

	heur := map[string]struct{}{}
	for _, r := range resp.Results {
		if r.Injection != nil && r.Injection.Score > v.InjectionScore {
			v.InjectionScore = r.Injection.Score
		}
		if r.Jailbreak != nil && r.Jailbreak.Score > v.JailbreakScore {
			v.JailbreakScore = r.Jailbreak.Score
		}
		for _, h := range r.Heuristics {
			heur[h] = struct{}{}
		}
	}
	for h := range heur {
		v.Heuristics = append(v.Heuristics, h)
	}
	sort.Strings(v.Heuristics)

	// A degraded session lowers the bar. The asynchronous scorer cannot stop
	// the request that reveals a slow attack, but it can make the next request
	// in that session harder to get through.
	factor := 1.0
	if sessionState == SessionDegraded || sessionState == SessionCritical {
		factor = p.Session.DegradedFactor
	}
	if v.check(p.Injection, v.InjectionScore, factor, ReasonInjection) ||
		v.check(p.Jailbreak, v.JailbreakScore, factor, ReasonJailbreak) {
		return v
	}

	if p.PII.Action != tenant.ActionOff {
		v.applyPII(p.PII, req, resp, owners)
		if v.Blocked() {
			return v
		}
	}
	v.settle()
	return v
}

// check applies one score policy. It returns true when the request is blocked.
func (v *Verdict) check(c tenant.CheckPolicy, score, factor float64, reason string) bool {
	if c.Action == tenant.ActionOff || score < c.Threshold*factor {
		return false
	}
	if c.Action == tenant.ActionBlock {
		v.Decision, v.Reason = DecisionBlock, reason
		return true
	}
	v.Flags = append(v.Flags, reason)
	return false
}

func (v *Verdict) applyPII(p tenant.PIIPolicy, req *oai.ChatRequest, resp *ScanResponse, owners []segOwner) {
	total := 0
	for _, r := range resp.Results {
		if r.PII != nil {
			total += len(r.PII.Entities)
		}
	}
	if total == 0 {
		return
	}
	switch p.Action {
	case tenant.ActionBlock:
		for _, r := range resp.Results {
			if r.PII != nil {
				for _, e := range r.PII.Entities {
					v.PIICounts[e.Type]++
				}
			}
		}
		v.Decision, v.Reason = DecisionBlock, ReasonPII
	case tenant.ActionFlag:
		for _, r := range resp.Results {
			if r.PII != nil {
				for _, e := range r.PII.Entities {
					v.PIICounts[e.Type]++
				}
			}
		}
		v.Flags = append(v.Flags, "pii")
	case tenant.ActionRedact:
		vault := NewVault()
		// Pass 1: scanned segments, using the detector's spans.
		texts := make([][]string, len(req.Messages))
		for i := range req.Messages {
			texts[i] = req.Messages[i].Texts()
		}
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
		for typ, n := range vault.Counts() {
			v.PIICounts[typ] = n
		}
		v.Vault = vault
	}
}

// settle picks the final non-blocking decision.
func (v *Verdict) settle() {
	switch {
	case len(v.Flags) > 0:
		v.Decision = DecisionFlag
	case v.Vault != nil && v.Vault.Len() > 0:
		v.Decision = DecisionRedact
	default:
		v.Decision = DecisionAllow
	}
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

func segments(t *tenant.Tenant, req *oai.ChatRequest) ([]Segment, []segOwner) {
	var segs []Segment
	var owners []segOwner
	for i := range req.Messages {
		m := &req.Messages[i]
		if !t.ScansRole(m.Role) {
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
