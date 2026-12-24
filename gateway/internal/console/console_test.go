package console

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/llm-security-gateway/gateway/internal/events"
	"github.com/llm-security-gateway/gateway/internal/tenant"
)

func newTenants(t *testing.T) *tenant.Store {
	t.Helper()
	s := tenant.NewStore(tenant.StaticLoader{Tenants: []tenant.StaticTenant{
		{ID: "acme", Name: "Acme", APIKey: DemoKeys["acme"], Config: json.RawMessage(`{"providers":["p"]}`)},
		{ID: "zeta", Name: "Zeta", APIKey: "sk-real-key-never-shown", HMACSecret: "s3cret", Config: json.RawMessage(`{"providers":["p"]}`)},
	}})
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func rec(id, tenantID, decision string, at time.Time) *Record {
	return &Record{RiskScore: 0.42, PolicyVersion: "v1", Interaction: &events.Interaction{
		RequestID: id, EventID: id, TenantID: tenantID, SessionID: "s1", Timestamp: at, Decision: decision,
		StatusCode: 200, Prompt: "mail [[EMAIL_ADDRESS_1]] <script>alert(1)</script>", Response: "ok",
		Detections: events.Detections{InjectionScore: 0.1, PIIEntities: map[string]int{"EMAIL_ADDRESS": 1}},
		LatencyMS:  events.Latency{Total: 120, Guard: 20, UpstreamTotal: 95},
	}}
}

func get(t *testing.T, h http.Handler, method, path string, hdr map[string]string, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestRingKeepsTheNewestAndListsNewestFirst(t *testing.T) {
	c := New(Options{Tenants: newTenants(t), Capacity: 3})
	now := time.Now()
	for i, id := range []string{"a", "b", "c", "d", "e"} {
		c.Record(rec(id, "acme", "allow", now.Add(time.Duration(i)*time.Second)))
	}
	got := c.snapshot()
	if len(got) != 3 || got[0].RequestID != "e" || got[1].RequestID != "d" || got[2].RequestID != "c" {
		t.Fatalf("snapshot = %v, want e d c", ids(got))
	}
	w, _ := get(t, c.Handler(), "GET", "/console/api/requests/a", nil, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("an evicted record answered %d, want 404", w.Code)
	}
}

func ids(rs []*Record) (out []string) {
	for _, r := range rs {
		out = append(out, r.RequestID)
	}
	return
}

func TestNilConsoleAndNilRecordAreSafe(t *testing.T) {
	var c *Console
	c.Record(rec("x", "acme", "allow", time.Now())) // the server calls this unconditionally
	New(Options{Tenants: newTenants(t)}).Record(nil)
	New(Options{Tenants: newTenants(t)}).Record(&Record{})
}

func TestOverviewCountsOnlyTheWindowAndFiltersWork(t *testing.T) {
	c := New(Options{Tenants: newTenants(t)})
	now := time.Now()
	c.Record(rec("old", "acme", "block", now.Add(-20*time.Minute))) // outside the five-minute window
	c.Record(rec("a", "acme", "allow", now.Add(-10*time.Second)))
	c.Record(rec("b", "acme", "block", now.Add(-5*time.Second)))
	c.Record(rec("c", "zeta", "redact", now.Add(-2*time.Second)))

	_, o := get(t, c.Handler(), "GET", "/console/api/overview", nil, "")
	if o["requests"].(float64) != 3 {
		t.Fatalf("requests = %v, want 3 (the 20-minute-old one is outside the window)", o["requests"])
	}
	d := o["decisions"].(map[string]any)
	if d["allow"].(float64) != 1 || d["block"].(float64) != 1 || d["redact"].(float64) != 1 {
		t.Fatalf("decisions = %v", d)
	}
	sum := 0.0
	for _, b := range o["buckets"].([]any) {
		sum += b.(map[string]any)["total"].(float64)
	}
	if sum != 3 {
		t.Fatalf("bucket totals = %v, want 3", sum)
	}

	w, _ := get(t, c.Handler(), "GET", "/console/api/requests?tenant=acme&decision=block", nil, "")
	var list []map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list) != 2 || list[0]["id"] != "b" || list[1]["id"] != "old" {
		t.Fatalf("filtered list = %v", list)
	}
}

func TestTenantsViewNeverExposesSecretsOrRealKeys(t *testing.T) {
	c := New(Options{Tenants: newTenants(t), DemoKeys: map[string]string{"acme": DemoKeys["acme"]}})
	w, _ := get(t, c.Handler(), "GET", "/console/api/tenants", nil, "")
	body := w.Body.String()
	for _, secret := range []string{"sk-real-key-never-shown", "s3cret"} {
		if strings.Contains(body, secret) {
			t.Fatalf("tenant view leaked %q", secret)
		}
	}
	if !strings.Contains(body, DemoKeys["acme"]) || !strings.Contains(body, `"requires_signature":true`) {
		t.Fatalf("demo key or signing flag missing: %s", body)
	}
}

func TestDetailReportsMissingSourcesInsteadOfFailing(t *testing.T) {
	c := New(Options{Tenants: newTenants(t)})
	c.Record(rec("0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f", "acme", "redact", time.Now()))
	w, o := get(t, c.Handler(), "GET", "/console/api/requests/0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f", nil, "")
	if w.Code != 200 || o["scores_note"] != "ClickHouse is not configured" {
		t.Fatalf("detail = %d %v", w.Code, o)
	}
	for _, path := range []string{"/console/api/audit/acme", "/console/api/audit/acme/prove/1"} {
		if w, _ := get(t, c.Handler(), "GET", path, nil, ""); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without a database answered %d, want 503", path, w.Code)
		}
	}
}

// An event id reaches a ClickHouse query. Anything that is not a UUID must
// never get that far.
func TestAsyncScoresRejectsAnythingThatIsNotAUUID(t *testing.T) {
	hit := false
	ch := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer ch.Close()
	c := New(Options{Tenants: newTenants(t), ClickHouse: ch.URL})
	for _, id := range []string{"", "x", "' OR 1=1 --", "0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f' OR '1'='1", "0193c3a27b1e7c3a9d2f1a2b3c4d5e6f0000"} {
		if _, note := c.asyncScores(context.Background(), id); note != "not an event id" || hit {
			t.Fatalf("id %q reached ClickHouse (note %q, hit %v)", id, note, hit)
		}
	}
	if _, note := c.asyncScores(context.Background(), "0193c3a2-7b1e-7c3a-9d2f-1a2b3c4d5e6f"); !hit || note == "not an event id" {
		t.Fatalf("a valid id was not queried (note %q)", note)
	}
}

func TestPlaygroundForwardsAsTheChosenTenantAndStripsConsoleHeaders(t *testing.T) {
	var auth, leaked, path string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		leaked = r.Header.Get("X-Console-Tenant") + r.Header.Get("X-Console-Key") + r.Header.Get("Cookie")
		w.Header().Set("X-Request-ID", "rid")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer gw.Close()
	c := New(Options{Tenants: newTenants(t), GatewayURL: gw.URL, DemoKeys: map[string]string{"acme": DemoKeys["acme"]}})

	w, _ := get(t, c.Handler(), "POST", "/console/api/chat", map[string]string{"X-Console-Tenant": "acme", "Cookie": "a=b"}, `{}`)
	if w.Code != 200 || auth != "Bearer "+DemoKeys["acme"] || path != "/v1/chat/completions" || leaked != "" {
		t.Fatalf("status %d auth %q path %q leaked %q", w.Code, auth, path, leaked)
	}
	if w.Header().Get("X-Request-ID") != "rid" {
		t.Fatal("the request id must reach the browser: the playground looks the analysis up by it")
	}
	// A tenant with no demo key cannot be impersonated from the console.
	if w, _ := get(t, c.Handler(), "POST", "/console/api/chat", map[string]string{"X-Console-Tenant": "zeta"}, `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("tenant without a demo key answered %d, want 400", w.Code)
	}
}

func TestStreamDeliversNewRecordsAndASlowSubscriberNeverBlocks(t *testing.T) {
	c := New(Options{Tenants: newTenants(t)})
	srv := httptest.NewServer(c.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/console/api/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, _ := br.ReadString('\n'); !strings.HasPrefix(line, ": connected") {
		t.Fatalf("first line = %q", line)
	}
	c.Record(rec("live-1", "acme", "block", time.Now()))
	deadline := time.After(3 * time.Second)
	got := make(chan string, 1)
	go func() {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "data: ") {
				got <- line
				return
			}
		}
	}()
	select {
	case line := <-got:
		if !strings.Contains(line, `"id":"live-1"`) || strings.Contains(line, "alert(1)</script>\"") && !strings.Contains(line, `\u003cscript`) {
			t.Fatalf("event = %s", line)
		}
	case <-deadline:
		t.Fatal("no event within 3 s")
	}

	// Nobody is reading now. Recording far more than the subscriber's buffer
	// must return promptly: the request path calls Record.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			c.Record(rec("flood", "acme", "allow", time.Now()))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Record blocked on a subscriber that was not reading")
	}
}

func TestIndexIsServedWithProtectiveHeaders(t *testing.T) {
	c := New(Options{Tenants: newTenants(t)})
	w, _ := get(t, c.Handler(), "GET", "/console/", nil, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "LLM Security Gateway · Console") {
		t.Fatalf("index = %d", w.Code)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("headers = %v", w.Header())
	}
	if w, _ := get(t, c.Handler(), "GET", "/console/../console.go", nil, ""); w.Code == 200 && strings.Contains(w.Body.String(), "package console") {
		t.Fatal("path traversal out of the embedded directory")
	}
}
