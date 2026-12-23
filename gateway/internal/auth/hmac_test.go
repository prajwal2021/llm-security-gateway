package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type memNonces struct {
	mu   sync.Mutex
	seen map[string]bool
	err  error
}

func (m *memNonces) FirstUse(_ context.Context, nonce string, _ time.Duration) (bool, error) {
	if m.err != nil {
		return false, m.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen[nonce] {
		return false, nil
	}
	m.seen[nonce] = true
	return true, nil
}

func TestVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"model":"m"}`)
	good := Sign("secret", body, now)

	cases := []struct {
		name   string
		secret string
		header string
		body   []byte
		at     time.Time
		want   error
	}{
		{"valid", "secret", good, body, now, nil},
		{"valid at edge of tolerance", "secret", good, body, now.Add(Tolerance), nil},
		{"missing", "secret", "", body, now, ErrMissing},
		{"garbage", "secret", "hello", body, now, ErrMalformed},
		{"non-hex signature", "secret", "t=1800000000,v1=zz", body, now, ErrMalformed},
		{"wrong secret", "other", good, body, now, ErrMismatch},
		{"body altered", "secret", good, []byte(`{"model":"x"}`), now, ErrMismatch},
		{"too old", "secret", good, body, now.Add(Tolerance + time.Second), ErrExpired},
		{"from the future", "secret", good, body, now.Add(-Tolerance - time.Second), ErrExpired},
		// The timestamp is inside the MAC: moving it invalidates the signature
		// rather than extending its life.
		{"timestamp rewritten", "secret", strings.Replace(good, "t=1800000000", "t=1800000300", 1), body, now.Add(5 * time.Minute), ErrMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Verify(context.Background(), tc.secret, tc.header, tc.body, tc.at, nil, "t")
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReplayIsRejectedOncePerTenant(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte("{}")
	h := Sign("s", body, now)
	n := &memNonces{seen: map[string]bool{}}

	if err := Verify(context.Background(), "s", h, body, now, n, "a"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(context.Background(), "s", h, body, now, n, "a"); !errors.Is(err, ErrReplayed) {
		t.Fatalf("second use must be a replay, got %v", err)
	}
	if err := Verify(context.Background(), "s", h, body, now, n, "b"); err != nil {
		t.Fatalf("nonces are scoped per tenant: %v", err)
	}
}

func TestNonceStoreOutageDoesNotRejectSignedRequests(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n := &memNonces{err: errors.New("redis down")}
	if err := Verify(context.Background(), "s", Sign("s", nil, now), nil, now, n, "a"); err != nil {
		t.Fatalf("got %v", err)
	}
}
