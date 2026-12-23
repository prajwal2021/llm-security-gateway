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
