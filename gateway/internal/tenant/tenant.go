// Package tenant holds tenant identity and security policy.
//
// Policy is data, not code: every threshold and action is a per-tenant setting
// loaded from Postgres. The detector service only produces scores; what a
// score *means* for a given customer is decided here.
package tenant

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
)

// Actions a policy can take.
const (
	ActionBlock  = "block"
	ActionFlag   = "flag"
	ActionRedact = "redact"
	ActionMask   = "mask"
	ActionOff    = "off"

	FailClosed = "fail_closed"
	FailOpen   = "fail_open"

	AuditAsync = "async"
	AuditSync  = "sync"
)

// CheckPolicy configures a score-based check.
type CheckPolicy struct {
	Threshold float64 `json:"threshold"`
	Action    string  `json:"action"` // block | flag | off
}

// PIIPolicy configures PII handling on the request path.
type PIIPolicy struct {
	Action    string   `json:"action"`    // redact | block | flag | off
	MinScore  float64  `json:"min_score"` // recognizer confidence floor
	Entities  []string `json:"entities"`  // nil = detector default set
	Rehydrate bool     `json:"rehydrate"` // put original values back into the response
}

// SessionPolicy configures how asynchronous session health feeds back into
// synchronous enforcement.
type SessionPolicy struct {
	// DegradedFactor multiplies the injection and jailbreak thresholds while a
	// session is degraded. 0.75 means "be 25% more suspicious".
	DegradedFactor float64 `json:"degraded_factor"`
	CriticalAction string  `json:"critical_action"` // block | flag | off
}

// Policy is a tenant's complete security policy.
type Policy struct {
	Injection       CheckPolicy   `json:"injection"`
	Jailbreak       CheckPolicy   `json:"jailbreak"`
	PII             PIIPolicy     `json:"pii"`
	SecretsOut      string        `json:"secrets_out"`       // mask | off
	OnDetectorError string        `json:"on_detector_error"` // fail_closed | fail_open
	Session         SessionPolicy `json:"session"`
	ScanRoles       []string      `json:"scan_roles"` // message roles sent to the detector
	Audit           string        `json:"audit"`      // async | sync
	// PromptLeak controls the system-prompt canary: off | mask | block.
	PromptLeak string `json:"prompt_leak"`
}

// RateLimit is a token bucket: RPS refill, Burst capacity.
type RateLimit struct {
	RPS   float64 `json:"rps"`
	Burst int     `json:"burst"`
}

// Config is the JSON document stored in tenants.config.
type Config struct {
	RateLimit RateLimit         `json:"rate_limit"`
	Providers []string          `json:"providers"` // failover order
	ModelMap  map[string]string `json:"model_map"` // optional per-tenant model aliases
	Policy    Policy            `json:"policy"`
	// ShadowPolicy, when present, is a candidate policy evaluated alongside the
	// live one on every request. It never affects the response; what it would
	// have decided is recorded, so a stricter policy can be judged on real
	// traffic before it is enforced.
	ShadowPolicy json.RawMessage `json:"shadow_policy,omitempty"`
	// MaxConcurrency bounds this tenant's in-flight requests per gateway
	// replica (bulkhead). 0 means the default.
	MaxConcurrency int `json:"max_concurrency"`
}

// Tenant is an authenticated caller.
type Tenant struct {
	ID         string
	Name       string
	APIKeyHash [32]byte
	HMACSecret string // empty = request signing not required
	Config
	PolicyVersion string // short hash of the effective policy, recorded in the audit log

	Shadow        *Policy // decoded ShadowPolicy; nil when none is configured
	ShadowVersion string
}

// DefaultPolicy is applied underneath whatever a tenant specifies.
func DefaultPolicy() Policy {
	return Policy{
		Injection:       CheckPolicy{Threshold: 0.85, Action: ActionBlock},
		Jailbreak:       CheckPolicy{Threshold: 0.80, Action: ActionBlock},
		PII:             PIIPolicy{Action: ActionRedact, MinScore: 0.5, Rehydrate: true},
		SecretsOut:      ActionMask,
		OnDetectorError: FailClosed,
		Session:         SessionPolicy{DegradedFactor: 0.75, CriticalAction: ActionBlock},
		ScanRoles:       []string{"user", "tool"},
		Audit:           AuditAsync,
		PromptLeak:      ActionOff,
	}
}

// Finalize decodes config JSON over the defaults, validates it and stamps the
// policy version. Decoding over a pre-filled struct means a tenant document
// only needs to list what it overrides.
func (t *Tenant) Finalize(rawConfig []byte) error {
	t.Config = Config{RateLimit: RateLimit{RPS: 20, Burst: 40}, Policy: DefaultPolicy()}
	if len(rawConfig) > 0 {
		if err := json.Unmarshal(rawConfig, &t.Config); err != nil {
			return fmt.Errorf("tenant %s: config: %w", t.ID, err)
		}
	}
	if t.MaxConcurrency == 0 {
		t.MaxConcurrency = DefaultMaxConcurrency
	}
	if err := t.validate(); err != nil {
		return fmt.Errorf("tenant %s: %w", t.ID, err)
	}
	t.PolicyVersion = policyVersion(t.Policy)

	if len(t.ShadowPolicy) > 0 {
		// The shadow policy is an overlay on the live one: it lists only what
		// the candidate changes.
		shadow := t.Policy
		shadow.ScanRoles = append([]string(nil), t.Policy.ScanRoles...)
		if err := json.Unmarshal(t.ShadowPolicy, &shadow); err != nil {
			return fmt.Errorf("tenant %s: shadow_policy: %w", t.ID, err)
		}
		if err := validatePolicy(shadow); err != nil {
			return fmt.Errorf("tenant %s: shadow_policy: %w", t.ID, err)
		}
		t.Shadow, t.ShadowVersion = &shadow, policyVersion(shadow)
	}
	return nil
}

// DefaultMaxConcurrency is the per-replica in-flight request cap for a tenant
// that does not set one.
const DefaultMaxConcurrency = 256

func policyVersion(p Policy) string {
	b, _ := json.Marshal(p) // struct field order is fixed, so this is canonical
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func (t *Tenant) validate() error {
	if t.ID == "" {
		return errors.New("empty id")
	}
	if len(t.Providers) == 0 {
		return errors.New("no providers configured")
	}
	if t.RateLimit.RPS <= 0 || t.RateLimit.Burst <= 0 {
		return errors.New("rate_limit.rps and rate_limit.burst must be positive")
	}
	if t.MaxConcurrency < 0 {
		return errors.New("max_concurrency must not be negative")
	}
	return validatePolicy(t.Policy)
}

func validatePolicy(p Policy) error {
	for name, c := range map[string]CheckPolicy{"injection": p.Injection, "jailbreak": p.Jailbreak} {
		if !oneOf(c.Action, ActionBlock, ActionFlag, ActionOff) {
			return fmt.Errorf("policy.%s.action %q is invalid", name, c.Action)
		}
		if c.Threshold <= 0 || c.Threshold > 1 {
			return fmt.Errorf("policy.%s.threshold must be in (0, 1]", name)
		}
	}
	if !oneOf(p.PII.Action, ActionRedact, ActionBlock, ActionFlag, ActionOff) {
		return fmt.Errorf("policy.pii.action %q is invalid", p.PII.Action)
	}
	if !oneOf(p.SecretsOut, ActionMask, ActionOff) {
		return fmt.Errorf("policy.secrets_out %q is invalid", p.SecretsOut)
	}
	if !oneOf(p.OnDetectorError, FailClosed, FailOpen) {
		return fmt.Errorf("policy.on_detector_error %q is invalid", p.OnDetectorError)
	}
	if !oneOf(p.Session.CriticalAction, ActionBlock, ActionFlag, ActionOff) {
		return fmt.Errorf("policy.session.critical_action %q is invalid", p.Session.CriticalAction)
	}
	if p.Session.DegradedFactor <= 0 || p.Session.DegradedFactor > 1 {
		return errors.New("policy.session.degraded_factor must be in (0, 1]")
	}
	if !oneOf(p.Audit, AuditAsync, AuditSync) {
		return fmt.Errorf("policy.audit %q is invalid", p.Audit)
	}
	if !oneOf(p.PromptLeak, ActionOff, ActionMask, ActionBlock) {
		return fmt.Errorf("policy.prompt_leak %q is invalid", p.PromptLeak)
	}
	return nil
}

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// ScansRole reports whether messages with this role go to the detector.
func (p Policy) ScansRole(role string) bool {
	for _, r := range p.ScanRoles {
		if r == role {
			return true
		}
	}
	return false
}

// HashAPIKey is the lookup key for an API key. Keys are high-entropy random
// strings, so a plain SHA-256 is the right tool: there is nothing to
// brute-force and no reason to pay bcrypt's cost on every request.
func HashAPIKey(key string) [32]byte { return sha256.Sum256([]byte(key)) }

// Loader fetches the full tenant set.
type Loader interface {
	Load(ctx context.Context) ([]*Tenant, error)
}

type snapshot struct {
	byKey map[[32]byte]*Tenant
	byID  map[string]*Tenant
}

// Store is a read-mostly tenant cache. Readers take a lock-free snapshot;
// Refresh swaps in a whole new map, so a request sees one consistent version
// of its tenant's policy from start to finish.
type Store struct {
	loader Loader
	snap   atomic.Pointer[snapshot]
}

// NewStore builds an empty store. Call Refresh before serving.
func NewStore(l Loader) *Store {
	s := &Store{loader: l}
	s.snap.Store(&snapshot{byKey: map[[32]byte]*Tenant{}, byID: map[string]*Tenant{}})
	return s
}

// Refresh reloads tenants. On error the previous snapshot stays in service:
// a database blip must not log every customer out.
func (s *Store) Refresh(ctx context.Context) error {
	tenants, err := s.loader.Load(ctx)
	if err != nil {
		return err
	}
	next := &snapshot{
		byKey: make(map[[32]byte]*Tenant, len(tenants)),
		byID:  make(map[string]*Tenant, len(tenants)),
	}
	for _, t := range tenants {
		next.byKey[t.APIKeyHash] = t
		next.byID[t.ID] = t
	}
	s.snap.Store(next)
	return nil
}

// Lookup resolves an API key. The map is keyed by the key's hash, so lookup
// time does not depend on how much of a guessed key is correct.
func (s *Store) Lookup(apiKey string) (*Tenant, bool) {
	t, ok := s.snap.Load().byKey[HashAPIKey(apiKey)]
	return t, ok
}

// All returns the loaded tenants in no particular order. The slice is the
// caller's; the tenants are shared and must not be modified.
func (s *Store) All() []*Tenant {
	snap := s.snap.Load()
	out := make([]*Tenant, 0, len(snap.byID))
	for _, t := range snap.byID {
		out = append(out, t)
	}
	return out
}

// Len returns the number of loaded tenants.
func (s *Store) Len() int { return len(s.snap.Load().byID) }
