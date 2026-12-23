package tenant

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestConfigOverlaysDefaults(t *testing.T) {
	tn := &Tenant{ID: "t"}
	err := tn.Finalize([]byte(`{"providers":["p"],"policy":{"pii":{"action":"block"},"injection":{"threshold":0.6,"action":"flag"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	p := tn.Policy
	if p.PII.Action != ActionBlock || p.Injection.Threshold != 0.6 || p.Injection.Action != ActionFlag {
		t.Fatalf("overrides not applied: %+v", p)
	}
	// Everything not mentioned keeps its default, including sibling fields of
	// an object that was partially specified.
	if p.Jailbreak != DefaultPolicy().Jailbreak || p.OnDetectorError != FailClosed || !p.PII.Rehydrate || p.PII.MinScore != 0.5 {
		t.Fatalf("defaults lost: %+v", p)
	}
	if tn.RateLimit.RPS != 20 || len(tn.PolicyVersion) != 12 {
		t.Fatalf("rate limit %+v version %q", tn.RateLimit, tn.PolicyVersion)
	}
}

func TestPolicyVersionTracksPolicyOnly(t *testing.T) {
	a, b, c := &Tenant{ID: "a"}, &Tenant{ID: "b"}, &Tenant{ID: "c"}
	_ = a.Finalize([]byte(`{"providers":["p"]}`))
	_ = b.Finalize([]byte(`{"providers":["q"],"rate_limit":{"rps":1,"burst":1}}`))
	_ = c.Finalize([]byte(`{"providers":["p"],"policy":{"jailbreak":{"threshold":0.5,"action":"block"}}}`))
	if a.PolicyVersion != b.PolicyVersion {
		t.Fatal("same policy must have the same version regardless of tenant or routing")
	}
	if a.PolicyVersion == c.PolicyVersion {
		t.Fatal("a threshold change must change the policy version")
	}
}

func TestInvalidConfigIsRejected(t *testing.T) {
	for want, cfg := range map[string]string{
		"no providers":      `{}`,
		"injection.action":  `{"providers":["p"],"policy":{"injection":{"threshold":0.5,"action":"delete"}}}`,
		"threshold":         `{"providers":["p"],"policy":{"jailbreak":{"threshold":1.5,"action":"block"}}}`,
		"on_detector_error": `{"providers":["p"],"policy":{"on_detector_error":"shrug"}}`,
		"rate_limit":        `{"providers":["p"],"rate_limit":{"rps":0,"burst":1}}`,
		"degraded_factor":   `{"providers":["p"],"policy":{"session":{"degraded_factor":0,"critical_action":"block"}}}`,
	} {
		err := (&Tenant{ID: "t"}).Finalize([]byte(cfg))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

type flipLoader struct {
	tenants []StaticTenant
	err     error
}

func (f *flipLoader) Load(ctx context.Context) ([]*Tenant, error) {
	if f.err != nil {
		return nil, f.err
	}
	return StaticLoader{Tenants: f.tenants}.Load(ctx)
}

func TestStoreKeepsLastGoodSnapshot(t *testing.T) {
	cfg := []byte(`{"providers":["p"]}`)
	l := &flipLoader{tenants: []StaticTenant{{ID: "a", APIKey: "key-a", Config: cfg}}}
	s := NewStore(l)
	if _, ok := s.Lookup("key-a"); ok {
		t.Fatal("empty store resolved a key")
	}
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tn, ok := s.Lookup("key-a"); !ok || tn.ID != "a" {
		t.Fatal("lookup failed after refresh")
	}

	l.err = errors.New("database unavailable")
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if _, ok := s.Lookup("key-a"); !ok {
		t.Fatal("a failed refresh must not log tenants out")
	}

	l.err, l.tenants = nil, []StaticTenant{{ID: "b", APIKey: "key-b", Config: cfg}}
	_ = s.Refresh(context.Background())
	if _, ok := s.Lookup("key-a"); ok {
		t.Fatal("a removed tenant's key must stop working at the next refresh")
	}
	if _, ok := s.Lookup("key-b"); !ok || s.Len() != 1 {
		t.Fatal("new tenant not visible")
	}
}

// --- tests added from mutation testing -----------------------------------

func TestValidationBoundaries(t *testing.T) {
	ok := func(cfg string) error { return (&Tenant{ID: "t"}).Finalize([]byte(cfg)) }
	valid := []string{
		`{"providers":["p"],"policy":{"injection":{"threshold":1,"action":"block"}}}`,      // 1.0 is allowed
		`{"providers":["p"],"policy":{"injection":{"threshold":0.0001,"action":"block"}}}`, // just above 0
		`{"providers":["p"],"policy":{"session":{"degraded_factor":1,"critical_action":"off"}}}`,
		`{"providers":["p"],"rate_limit":{"rps":0.001,"burst":1}}`,
		`{"providers":["p"],"max_concurrency":1}`,
	}
	for _, cfg := range valid {
		if err := ok(cfg); err != nil {
			t.Errorf("rejected a valid config %s: %v", cfg, err)
		}
	}
	invalid := []string{
		`{"providers":["p"],"policy":{"injection":{"threshold":0,"action":"block"}}}`,
		`{"providers":["p"],"policy":{"jailbreak":{"threshold":1.0001,"action":"block"}}}`,
		`{"providers":["p"],"policy":{"session":{"degraded_factor":1.01,"critical_action":"off"}}}`,
		`{"providers":["p"],"rate_limit":{"rps":1,"burst":0}}`,
		`{"providers":["p"],"rate_limit":{"rps":-1,"burst":1}}`,
		`{"providers":["p"],"max_concurrency":-1}`,
		`{"providers":["p"],"policy":{"prompt_leak":"shout"}}`,
		`{"providers":["p"],"shadow_policy":{"injection":{"threshold":9,"action":"block"}}}`,
		`{"providers":["p"],"shadow_policy":"not an object"}`,
	}
	for _, cfg := range invalid {
		if err := ok(cfg); err == nil {
			t.Errorf("accepted an invalid config %s", cfg)
		}
	}
}

func TestMaxConcurrencyDefaultAndOverride(t *testing.T) {
	a, b, c := &Tenant{ID: "a"}, &Tenant{ID: "b"}, &Tenant{ID: "c"}
	_ = a.Finalize([]byte(`{"providers":["p"]}`))
	_ = b.Finalize([]byte(`{"providers":["p"],"max_concurrency":7}`))
	if err := c.Finalize(nil); err == nil {
		t.Fatal("an empty config has no providers and must be rejected")
	}
	if a.MaxConcurrency != DefaultMaxConcurrency || b.MaxConcurrency != 7 {
		t.Fatalf("max_concurrency: default=%d explicit=%d", a.MaxConcurrency, b.MaxConcurrency)
	}
}

func TestShadowPolicyIsAnOverlayOnTheLivePolicy(t *testing.T) {
	tn := &Tenant{ID: "t"}
	err := tn.Finalize([]byte(`{"providers":["p"],
		"policy":{"injection":{"threshold":0.9,"action":"flag"},"pii":{"action":"off"},"scan_roles":["user"]},
		"shadow_policy":{"injection":{"threshold":0.6,"action":"block"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if tn.Shadow == nil || tn.Shadow.Injection.Action != ActionBlock || tn.Shadow.Injection.Threshold != 0.6 {
		t.Fatalf("shadow override not applied: %+v", tn.Shadow)
	}
	// What the candidate does not mention is inherited from the live policy.
	if tn.Shadow.PII.Action != ActionOff || !tn.Shadow.ScansRole("user") || tn.Shadow.ScansRole("tool") {
		t.Fatalf("shadow did not inherit the live policy: %+v", tn.Shadow)
	}
	// The live policy is untouched, and the two have different versions.
	if tn.Policy.Injection.Action != ActionFlag || tn.ShadowVersion == tn.PolicyVersion || tn.ShadowVersion == "" {
		t.Fatalf("live=%+v versions %q %q", tn.Policy.Injection, tn.PolicyVersion, tn.ShadowVersion)
	}
	plain := &Tenant{ID: "p"}
	_ = plain.Finalize([]byte(`{"providers":["p"]}`))
	if plain.Shadow != nil || plain.ShadowVersion != "" {
		t.Fatal("no shadow policy configured, none expected")
	}
}
