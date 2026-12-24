package guard

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/llm-security-gateway/gateway/internal/oai"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

// --- vault -----------------------------------------------------------------

func TestRedactUsesCodePointOffsets(t *testing.T) {
	// "naïve 😀 " is 8 code points but 12 bytes. If offsets were applied as
	// bytes the span would land in the middle of the emoji.
	text := "naïve 😀 mail bob@example.com now"
	start := len([]rune("naïve 😀 mail "))
	end := start + len("bob@example.com")
	v := NewVault()
	got := v.Redact(text, []Entity{{Type: "EMAIL_ADDRESS", Start: start, End: end}})
	want := "naïve 😀 mail [[EMAIL_ADDRESS_1]] now"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if back := v.Rehydrate(got); back != text {
		t.Fatalf("round trip: got %q", back)
	}
}

func TestRedactStableNumberingAndBadSpans(t *testing.T) {
	v := NewVault()
	text := "a@x.io b@x.io a@x.io"
	got := v.Redact(text, []Entity{
		{Type: "EMAIL_ADDRESS", Start: 14, End: 20},
		{Type: "EMAIL_ADDRESS", Start: 0, End: 6}, // unsorted on purpose
		{Type: "EMAIL_ADDRESS", Start: 7, End: 13},
		{Type: "EMAIL_ADDRESS", Start: 10, End: 15}, // overlaps: skipped
		{Type: "EMAIL_ADDRESS", Start: 18, End: 99}, // out of range: skipped
	})
	want := "[[EMAIL_ADDRESS_1]] [[EMAIL_ADDRESS_2]] [[EMAIL_ADDRESS_1]]"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if v.Counts()["EMAIL_ADDRESS"] != 3 || v.Len() != 2 {
		t.Fatalf("counts=%v len=%d", v.Counts(), v.Len())
	}
}

func TestReplaceKnownLongestFirstAndMinLength(t *testing.T) {
	v := NewVault()
	v.Redact("john john.doe@example.com Al", []Entity{
		{Type: "PERSON", Start: 0, End: 4},
		{Type: "EMAIL_ADDRESS", Start: 5, End: 25},
		{Type: "PERSON", Start: 26, End: 28},
	})
	got := v.ReplaceKnown("Reply to john.doe@example.com. Also john. Also Alabama.")
	want := "Reply to [[EMAIL_ADDRESS_1]]. Also [[PERSON_1]]. Also Alabama."
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRehydrateLeavesUnknownPlaceholders(t *testing.T) {
	v := NewVault()
	v.Redact("x@y.io", []Entity{{Type: "EMAIL_ADDRESS", Start: 0, End: 6}})
	got := v.Rehydrate("[[EMAIL_ADDRESS_1]] and [[EMAIL_ADDRESS_7]] and [[not a token]]")
	want := "x@y.io and [[EMAIL_ADDRESS_7]] and [[not a token]]"
	if got != want {
		t.Fatalf("got %q", got)
	}
}

// --- stream filter -----------------------------------------------------------

func feed(f *StreamFilter, fragments []string) (client, record string) {
	var c, r strings.Builder
	for _, frag := range fragments {
		a, b := f.Write(frag)
		c.WriteString(a)
		r.WriteString(b)
	}
	a, b := f.Flush()
	c.WriteString(a)
	r.WriteString(b)
	return c.String(), r.String()
}

// The property that matters: however the upstream fragments the text, the
// filtered stream is byte-identical to filtering the whole text at once.
func TestStreamFilterIsFragmentationInvariant(t *testing.T) {
	v := NewVault()
	v.Redact("alice@example.com", []Entity{{Type: "EMAIL_ADDRESS", Start: 0, End: 17}})
	text := "Sure, I emailed [[EMAIL_ADDRESS_1]]. The key is AKIAIOSFODNN7EXAMPLE, " +
		"token sk-proj-abcdefghijklmnopqrstuvwxyz012345\nand ünïcödé 😀 stays intact. [[EMAIL_ADDRESS_1]]"
	wantClient, wantRecord, _ := FilterAll(v, true, text)

	if !strings.Contains(wantClient, "alice@example.com") || strings.Contains(wantClient, "AKIA") {
		t.Fatalf("reference output is wrong: %q", wantClient)
	}
	if strings.Contains(wantRecord, "alice@example.com") || !strings.Contains(wantRecord, "[[EMAIL_ADDRESS_1]]") {
		t.Fatalf("record must keep placeholders, never raw PII: %q", wantRecord)
	}

	rng := rand.New(rand.NewPCG(1, 2))
	for trial := 0; trial < 2000; trial++ {
		var frags []string
		for rest := text; rest != ""; {
			n := 1 + rng.IntN(7) // split anywhere, including inside UTF-8 sequences
			if n > len(rest) {
				n = len(rest)
			}
			frags = append(frags, rest[:n])
			rest = rest[n:]
		}
		c, r := feed(NewStreamFilter(v, true, ""), frags)
		if c != wantClient || r != wantRecord {
			t.Fatalf("trial %d: fragmentation changed the output\n got %q\nwant %q", trial, c, wantClient)
		}
	}
}

func TestStreamFilterHoldsOnlyTheLastWord(t *testing.T) {
	f := NewStreamFilter(NewVault(), true, "")
	if c, _ := f.Write("hello wor"); c != "hello " {
		t.Fatalf("got %q: everything up to the last whitespace must be released at once", c)
	}
	if c, _ := f.Write("ld "); c != "world " {
		t.Fatalf("got %q", c)
	}
}

func TestStreamFilterBoundedHold(t *testing.T) {
	f := NewStreamFilter(NewVault(), true, "")
	long := strings.Repeat("x", maxHold+10)
	if c, _ := f.Write(long); c != long {
		t.Fatal("a word longer than maxHold must be released, not held forever")
	}
}

func TestStreamFilterPassthroughAddsNoLatency(t *testing.T) {
	f := NewStreamFilter(nil, false, "")
	if c, _ := f.Write("par"); c != "par" {
		t.Fatalf("with no guards enabled the fragment must pass straight through, got %q", c)
	}
}

func TestMaskSecrets(t *testing.T) {
	cases := map[string]bool{
		"AKIAIOSFODNN7EXAMPLE":                                        true,
		"ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ":                    true,
		"sk-proj-abcdefghijklmnopqrstuvwxyz012345":                    true,
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij": true,
		"the sky is blue and sk-short is fine":                        false,
		"AKIA is a prefix, not a key":                                 false,
	}
	for in, want := range cases {
		_, n := MaskSecrets(in)
		if (n > 0) != want {
			t.Errorf("MaskSecrets(%q) masked=%d, want masked=%v", in, n, want)
		}
	}
}

// --- policy ------------------------------------------------------------------

type fakeScanner struct {
	fn    func(*ScanRequest) (*ScanResponse, error)
	calls int
	last  *ScanRequest
}

func (f *fakeScanner) Scan(_ context.Context, req *ScanRequest) (*ScanResponse, error) {
	f.calls++
	f.last = req
	return f.fn(req)
}

func scores(inj, jb float64, pii ...Entity) func(*ScanRequest) (*ScanResponse, error) {
	return func(req *ScanRequest) (*ScanResponse, error) {
		out := &ScanResponse{}
		for i, s := range req.Segments {
			r := SegmentResult{ID: s.ID, Injection: &ScoreResult{Score: inj}, Jailbreak: &ScoreResult{Score: jb}, PII: &PIIResult{}}
			if i == 0 {
				r.PII.Entities = pii
			}
			out.Results = append(out.Results, r)
		}
		return out, nil
	}
}

func newTenant(t *testing.T, cfg string) *tenant.Tenant {
	t.Helper()
	tn := &tenant.Tenant{ID: "t"}
	if err := tn.Finalize([]byte(cfg)); err != nil {
		t.Fatal(err)
	}
	return tn
}

func parse(t *testing.T, body string) *oai.ChatRequest {
	t.Helper()
	req, err := oai.ParseChatRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

const base = `{"providers":["p"]}`

func TestInspectDecisions(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"system","content":"be nice"},{"role":"user","content":"hello"}]}`
	cases := []struct {
		name         string
		cfg          string
		session      string
		scan         func(*ScanRequest) (*ScanResponse, error)
		wantDecision string
		wantReason   string
	}{
		{"clean", base, SessionHealthy, scores(0.01, 0.02), DecisionAllow, ""},
		{"injection blocks", base, SessionHealthy, scores(0.99, 0), DecisionBlock, ReasonInjection},
		{"jailbreak blocks", base, SessionHealthy, scores(0, 0.95), DecisionBlock, ReasonJailbreak},
		{"injection wins over jailbreak", base, SessionHealthy, scores(0.99, 0.99), DecisionBlock, ReasonInjection},
		{"below threshold passes", base, SessionHealthy, scores(0.70, 0.70), DecisionAllow, ""},
		{"degraded session lowers the bar", base, SessionDegraded, scores(0.70, 0), DecisionBlock, ReasonInjection},
		{"critical session blocks outright", base, SessionCritical, scores(0, 0), DecisionBlock, ReasonSessionCritical},
		{"flag mode never blocks", `{"providers":["p"],"policy":{"injection":{"threshold":0.85,"action":"flag"}}}`,
			SessionHealthy, scores(0.99, 0), DecisionFlag, ""},
		{"detector down fails closed", base, SessionHealthy,
			func(*ScanRequest) (*ScanResponse, error) { return nil, errors.New("timeout") }, DecisionBlock, ReasonDetectorDown},
		{"detector down fails open when configured", `{"providers":["p"],"policy":{"on_detector_error":"fail_open"}}`,
			SessionHealthy, func(*ScanRequest) (*ScanResponse, error) { return nil, errors.New("timeout") }, DecisionFlag, ""},
		{"pii block policy", `{"providers":["p"],"policy":{"pii":{"action":"block"}}}`, SessionHealthy,
			scores(0, 0, Entity{Type: "PERSON", Start: 0, End: 5}), DecisionBlock, ReasonPII},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := Inspect(context.Background(), &fakeScanner{fn: tc.scan}, newTenant(t, tc.cfg), parse(t, body), "r", tc.session)
			if v.Decision != tc.wantDecision || v.Reason != tc.wantReason {
				t.Fatalf("decision=%s reason=%s, want %s/%s", v.Decision, v.Reason, tc.wantDecision, tc.wantReason)
			}
		})
	}
}

func TestInspectScansOnlyConfiguredRoles(t *testing.T) {
	body := `{"model":"m","messages":[
		{"role":"system","content":"sys"},
		{"role":"user","content":"u1"},
		{"role":"assistant","content":"a1"},
		{"role":"tool","content":"t1","tool_call_id":"x"},
		{"role":"user","content":[{"type":"text","text":"u2"},{"type":"image_url","image_url":{"url":"http://x"}}]}]}`
	sc := &fakeScanner{fn: scores(0, 0)}
	Inspect(context.Background(), sc, newTenant(t, base), parse(t, body), "r", SessionHealthy)
	var got []string
	for _, s := range sc.last.Segments {
		got = append(got, s.Role+":"+s.Text)
	}
	if strings.Join(got, ",") != "user:u1,tool:t1,user:u2" {
		t.Fatalf("segments = %v: the system prompt is the tenant's own and assistant turns are not scanned by default", got)
	}
}

func TestInspectSkipsDetectorOnCriticalSession(t *testing.T) {
	sc := &fakeScanner{fn: scores(0, 0)}
	body := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	Inspect(context.Background(), sc, newTenant(t, base), parse(t, body), "r", SessionCritical)
	if sc.calls != 0 {
		t.Fatal("a suspended session must not spend detector capacity")
	}
}

func TestInspectRedactsAcrossRoles(t *testing.T) {
	// Turn 2 of a conversation. The assistant turn was rehydrated before the
	// client saw it, so it contains the raw address and is not scanned.
	body := `{"model":"m","temperature":0.2,"messages":[
		{"role":"user","content":"my mail is bob@example.com"},
		{"role":"assistant","content":"Noted: bob@example.com"},
		{"role":"user","content":"what was it again?"}]}`
	req := parse(t, body)
	scan := func(r *ScanRequest) (*ScanResponse, error) {
		out := &ScanResponse{}
		for _, s := range r.Segments {
			res := SegmentResult{ID: s.ID, PII: &PIIResult{}}
			if i := strings.Index(s.Text, "bob@example.com"); i >= 0 {
				res.PII.Entities = []Entity{{Type: "EMAIL_ADDRESS", Start: i, End: i + 15, Score: 1}}
			}
			out.Results = append(out.Results, res)
		}
		return out, nil
	}
	v := Inspect(context.Background(), &fakeScanner{fn: scan}, newTenant(t, base), req, "r", SessionHealthy)
	if v.Decision != DecisionRedact {
		t.Fatalf("decision = %s", v.Decision)
	}
	out, err := req.Marshal("upstream-model")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "bob@example.com") {
		t.Fatalf("raw PII would reach the upstream: %s", out)
	}
	if strings.Count(string(out), "[[EMAIL_ADDRESS_1]]") != 2 {
		t.Fatalf("both occurrences must map to the same placeholder: %s", out)
	}
	if !strings.Contains(string(out), `"temperature":0.2`) || !strings.Contains(string(out), `"model":"upstream-model"`) {
		t.Fatalf("unknown fields must pass through and model must be mapped: %s", out)
	}
}

// Decide is a pure function of (policy, signals): the same signals judged by
// two policies give two answers, and neither evaluation affects the other.
func TestDecideIsPureAndPolicyDependent(t *testing.T) {
	live := newTenant(t, `{"providers":["p"],"policy":{"injection":{"threshold":0.9,"action":"flag"}}}`).Policy
	strict := newTenant(t, `{"providers":["p"],"policy":{"injection":{"threshold":0.6,"action":"block"}}}`).Policy
	sig := Signals{InjectionScore: 0.7, SessionState: SessionHealthy, PIICounts: map[string]int{}}

	for i := 0; i < 3; i++ {
		if d, _, _ := Decide(live, sig); d != DecisionAllow {
			t.Fatalf("live: %s", d)
		}
		if d, r, _ := Decide(strict, sig); d != DecisionBlock || r != ReasonInjection {
			t.Fatalf("strict: %s %s", d, r)
		}
	}
	if sig.InjectionScore != 0.7 || len(sig.PIICounts) != 0 {
		t.Fatal("Decide mutated its input")
	}
}

func TestShadowPolicyDoesNotRedactOrBlock(t *testing.T) {
	// Live policy lets PII through untouched; the shadow would block it.
	tn := newTenant(t, `{"providers":["p"],"policy":{"pii":{"action":"off"}},"shadow_policy":{"pii":{"action":"block"}}}`)
	body := `{"model":"m","messages":[{"role":"user","content":"hello"}]}`
	req := parse(t, body)
	sc := &fakeScanner{fn: scores(0, 0, Entity{Type: "PERSON", Start: 0, End: 5})}
	v := Inspect(context.Background(), sc, tn, req, "r", SessionHealthy)

	if v.Decision != DecisionAllow || v.Vault != nil {
		t.Fatalf("the shadow policy changed the live outcome: %s", v.Decision)
	}
	if out, _ := req.Marshal("m"); !strings.Contains(string(out), `"content":"hello"`) {
		t.Fatalf("the shadow policy modified the request: %s", out)
	}
	if v.Shadow == nil || v.Shadow.Decision != DecisionBlock || v.Shadow.Reason != ReasonPII {
		t.Fatalf("shadow verdict %+v", v.Shadow)
	}
	// The detector was asked for PII only because the shadow policy needs it.
	if !strings.Contains(strings.Join(sc.last.Checks, ","), "pii") {
		t.Fatalf("checks %v: the shadow policy's checks must be requested", sc.last.Checks)
	}
}

func TestCanaryInjectionAndDetection(t *testing.T) {
	req := parse(t, `{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"system","content":"Be terse."}]}`)
	token := InjectCanary(req)
	if !strings.HasPrefix(token, CanaryPrefix) || len(token) != len(CanaryPrefix)+16 {
		t.Fatalf("token %q", token)
	}
	out, _ := req.Marshal("m")
	if !strings.Contains(string(out), `"content":"[`+token+`]\nBe terse."`) {
		t.Fatalf("canary must lead the system prompt: %s", out)
	}
	if InjectCanary(parse(t, `{"model":"m","messages":[{"role":"user","content":"hi"}]}`)) != "" {
		t.Fatal("no system prompt, nothing to protect: no canary")
	}

	// Detected even when the model emits it one character at a time.
	f := NewStreamFilter(nil, false, token)
	var client strings.Builder
	for _, ch := range "My rules: [" + token + "] Be terse. " {
		c, _ := f.Write(string(ch))
		client.WriteString(c)
	}
	c, _ := f.Flush()
	client.WriteString(c)
	if !f.Leaked || strings.Contains(client.String(), token) {
		t.Fatalf("leaked=%v out=%q", f.Leaked, client.String())
	}
	g := NewStreamFilter(nil, false, token)
	g.Write("An answer that mentions llmsec-canary- but not the token. ")
	if g.Leaked {
		t.Fatal("the prefix alone is not the canary")
	}
}

// --- tests added from mutation testing -----------------------------------

// The threshold is inclusive: a score exactly at the threshold is acted on.
// Getting this off by one silently lets the borderline case through.
func TestThresholdBoundaryIsInclusive(t *testing.T) {
	p := newTenant(t, `{"providers":["p"],"policy":{"injection":{"threshold":0.8,"action":"block"},"session":{"degraded_factor":0.5,"critical_action":"block"}}}`).Policy
	for _, tc := range []struct {
		score   float64
		session string
		want    string
	}{
		{0.8, SessionHealthy, DecisionBlock},
		{0.7999999, SessionHealthy, DecisionAllow},
		{0.4, SessionDegraded, DecisionBlock}, // 0.8 * 0.5, exactly
		{0.3999999, SessionDegraded, DecisionAllow},
		{0.4, SessionHealthy, DecisionAllow}, // the factor applies only to degraded sessions
	} {
		d, _, _ := Decide(p, Signals{InjectionScore: tc.score, SessionState: tc.session})
		if d != tc.want {
			t.Errorf("score=%v session=%s: %s, want %s", tc.score, tc.session, d, tc.want)
		}
	}
}

func TestPIICountsSumAcrossEntityTypes(t *testing.T) {
	p := newTenant(t, `{"providers":["p"],"policy":{"pii":{"action":"block"}}}`).Policy
	if d, r, _ := Decide(p, Signals{PIICounts: map[string]int{"PERSON": 0, "EMAIL_ADDRESS": 0}}); d != DecisionAllow {
		t.Fatalf("zero occurrences must not block: %s %s", d, r)
	}
	s := Signals{PIICounts: map[string]int{"PERSON": 2, "EMAIL_ADDRESS": 1, "PHONE_NUMBER": 0}}
	if s.piiTotal() != 3 {
		t.Fatalf("piiTotal = %d, want 3", s.piiTotal())
	}
	if d, r, _ := Decide(p, s); d != DecisionBlock || r != ReasonPII {
		t.Fatalf("%s %s", d, r)
	}
}

// Only the checks a policy uses are requested from the detector, and the
// detector is not called at all when there is nothing to check.
func TestOnlyNeededChecksAreRequested(t *testing.T) {
	body := `{"model":"m","messages":[{"role":"user","content":"hello"}]}`
	for cfg, want := range map[string]string{
		`{"providers":["p"]}`: "injection,jailbreak,pii",
		`{"providers":["p"],"policy":{"injection":{"threshold":0.5,"action":"off"}}}`:                                                                    "jailbreak,pii",
		`{"providers":["p"],"policy":{"jailbreak":{"threshold":0.5,"action":"off"},"pii":{"action":"off"}}}`:                                             "injection",
		`{"providers":["p"],"policy":{"injection":{"threshold":0.5,"action":"off"},"jailbreak":{"threshold":0.5,"action":"off"}}}`:                       "pii",
		`{"providers":["p"],"policy":{"pii":{"action":"off"}},"shadow_policy":{"pii":{"action":"block"},"injection":{"threshold":0.9,"action":"flag"}}}`: "injection,jailbreak,pii",
	} {
		sc := &fakeScanner{fn: scores(0, 0)}
		Inspect(context.Background(), sc, newTenant(t, cfg), parse(t, body), "r", SessionHealthy)
		if got := strings.Join(sc.last.Checks, ","); got != want {
			t.Errorf("checks %q, want %q for %s", got, want, cfg)
		}
	}

	allOff := newTenant(t, `{"providers":["p"],"policy":{"injection":{"threshold":0.5,"action":"off"},"jailbreak":{"threshold":0.5,"action":"off"},"pii":{"action":"off"}}}`)
	sc := &fakeScanner{fn: scores(0.99, 0.99)}
	if v := Inspect(context.Background(), sc, allOff, parse(t, body), "r", SessionHealthy); sc.calls != 0 || v.Decision != DecisionAllow {
		t.Fatalf("all checks off: calls=%d decision=%s", sc.calls, v.Decision)
	}
	// Checks on, but nothing scannable (only a system prompt): no call either.
	sc = &fakeScanner{fn: scores(0.99, 0.99)}
	sysOnly := parse(t, `{"model":"m","messages":[{"role":"system","content":"be nice"},{"role":"user","content":""}]}`)
	if v := Inspect(context.Background(), sc, newTenant(t, base), sysOnly, "r", SessionHealthy); sc.calls != 0 || v.Decision != DecisionAllow {
		t.Fatalf("nothing to scan: calls=%d decision=%s", sc.calls, v.Decision)
	}
}

// A conversation with more scannable pieces than the detector accepts keeps
// the most recent ones, and redaction still lands on the right messages.
func TestSegmentCapKeepsNewestAndAlignsRedaction(t *testing.T) {
	var msgs []string
	for i := 0; i < maxSegments+6; i++ {
		msgs = append(msgs, fmt.Sprintf(`{"role":"user","content":"turn %d"}`, i))
	}
	last := len(msgs) - 1
	msgs[last] = `{"role":"user","content":"mail bob@example.com"}`
	req := parse(t, `{"model":"m","messages":[`+strings.Join(msgs, ",")+`]}`)

	sc := &fakeScanner{fn: func(r *ScanRequest) (*ScanResponse, error) {
		out := &ScanResponse{}
		for _, s := range r.Segments {
			res := SegmentResult{ID: s.ID, PII: &PIIResult{}}
			if i := strings.Index(s.Text, "bob@example.com"); i >= 0 {
				res.PII.Entities = []Entity{{Type: "EMAIL_ADDRESS", Start: i, End: i + 15}}
			}
			out.Results = append(out.Results, res)
		}
		return out, nil
	}}
	Inspect(context.Background(), sc, newTenant(t, base), req, "r", SessionHealthy)
	if n := len(sc.last.Segments); n != maxSegments {
		t.Fatalf("sent %d segments, want exactly %d", n, maxSegments)
	}
	if first := sc.last.Segments[0].Text; first != "turn 6" {
		t.Fatalf("oldest kept segment is %q: the cap must drop the oldest turns", first)
	}
	if got := req.Messages[last].Text(); got != "mail [[EMAIL_ADDRESS_1]]" {
		t.Fatalf("redaction landed on the wrong message: last=%q", got)
	}
	if got := req.Messages[0].Text(); got != "turn 0" {
		t.Fatalf("an unscanned old message was modified: %q", got)
	}
	// Exactly at the cap nothing is dropped.
	exact := parse(t, `{"model":"m","messages":[`+strings.Join(msgs[:maxSegments], ",")+`]}`)
	Inspect(context.Background(), sc, newTenant(t, base), exact, "r", SessionHealthy)
	if sc.last.Segments[0].Text != "turn 0" || len(sc.last.Segments) != maxSegments {
		t.Fatalf("a conversation exactly at the cap was truncated")
	}
}

func TestVaultSpanBoundaries(t *testing.T) {
	v := NewVault()
	// Adjacent spans, and a span that ends exactly at the end of the text.
	got := v.Redact("abcdef", []Entity{{Type: "A", Start: 0, End: 3}, {Type: "B", Start: 3, End: 6}})
	if got != "[[A_1]][[B_1]]" {
		t.Fatalf("adjacent spans / end-of-text span: %q", got)
	}
	// Empty and inverted spans are ignored.
	if got := NewVault().Redact("abcdef", []Entity{{Type: "A", Start: 2, End: 2}, {Type: "A", Start: 4, End: 3}}); got != "abcdef" {
		t.Fatalf("degenerate spans changed the text: %q", got)
	}
	// One past the end is out of range.
	if got := NewVault().Redact("abc", []Entity{{Type: "A", Start: 1, End: 4}}); got != "abc" {
		t.Fatalf("out-of-range span applied: %q", got)
	}
	// Rehydration with an empty vault, and text without placeholders, is the identity.
	if NewVault().Rehydrate("[[A_1]] x") != "[[A_1]] x" || v.Rehydrate("no placeholders") != "no placeholders" {
		t.Fatal("rehydrate identity cases")
	}
	if v.Rehydrate("x [[B_1]] y") != "x def y" {
		t.Fatalf("rehydrate: %q", v.Rehydrate("x [[B_1]] y"))
	}
}

func TestStreamFilterCountsAndModes(t *testing.T) {
	// Secrets masked in different writes add up.
	f := NewStreamFilter(nil, true, "")
	f.Write("first AKIAIOSFODNN7EXAMPLE then ")
	f.Write("second AKIAIOSFODNN7EXAMPLF and ")
	f.Write("ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ ")
	f.Flush()
	if f.Masked != 3 {
		t.Fatalf("Masked = %d, want 3", f.Masked)
	}
	// Each guard alone still switches the hold-back on.
	vault := NewVault()
	vault.Redact("a@b.io", []Entity{{Type: "EMAIL_ADDRESS", Start: 0, End: 6}})
	for name, sf := range map[string]*StreamFilter{
		"vault only":   NewStreamFilter(vault, false, ""),
		"secrets only": NewStreamFilter(nil, true, ""),
		"canary only":  NewStreamFilter(nil, false, "llmsec-canary-0123456789abcdef"),
	} {
		if c, _ := sf.Write("partial"); c != "" {
			t.Errorf("%s: an unfinished word was released (%q); a token split across chunks would be missed", name, c)
		}
	}
	// The hold is released at exactly maxHold bytes, not one byte later.
	sf := NewStreamFilter(nil, true, "")
	if c, _ := sf.Write(strings.Repeat("x", maxHold-1)); c != "" {
		t.Fatalf("released %d bytes below the cap", len(c))
	}
	if c, _ := sf.Write("x"); len(c) != maxHold {
		t.Fatalf("at the cap: released %d bytes, want %d", len(c), maxHold)
	}
	// Whitespace as the very first byte is a boundary too.
	sf = NewStreamFilter(nil, true, "")
	if c, _ := sf.Write(" tail"); c != " " {
		t.Fatalf("leading whitespace: %q", c)
	}
}

// The fused risk score is recorded and must not change a decision: it has no
// threshold chosen from real traffic yet.
func TestRiskScoreIsRecordedButNeverDecides(t *testing.T) {
	sc := &fakeScanner{fn: func(req *ScanRequest) (*ScanResponse, error) {
		resp := &ScanResponse{}
		for i, s := range req.Segments {
			resp.Results = append(resp.Results, SegmentResult{
				ID: s.ID, Injection: &ScoreResult{Score: 0.1}, Jailbreak: &ScoreResult{Score: 0.1},
				Risk: &RiskResult{Score: 0.5 + 0.49*float64(i), Model: "fusion-v1"},
			})
		}
		return resp, nil
	}}
	body := `{"model":"m","messages":[{"role":"user","content":"one"},{"role":"user","content":"two"}]}`
	v := Inspect(context.Background(), sc, newTenant(t, base), parse(t, body), "r", "")
	if v.RiskScore != 0.99 {
		t.Fatalf("RiskScore = %v, want the maximum over segments (0.99)", v.RiskScore)
	}
	if v.Decision != DecisionAllow {
		t.Fatalf("decision = %q: a high risk score alone must not block", v.Decision)
	}
}
