// Package auth verifies request signatures.
//
// A bearer API key proves who is calling. It does not prove the body was not
// altered in transit by something between the customer and the gateway (a
// corporate proxy, a compromised sidecar), and a captured request can be
// replayed forever. Tenants that care opt in to signing:
//
//	X-LLMSec-Signature: t=<unix seconds>,v1=<hex(HMAC-SHA256(secret, t + "." + body))>
//
// The timestamp is inside the MAC, so it cannot be changed without the
// secret; requests outside the tolerance window are rejected; and inside the
// window each signature is accepted once (see NonceStore).
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// SignatureHeader carries the request signature.
const SignatureHeader = "X-LLMSec-Signature"

// Tolerance is the accepted clock skew in either direction.
const Tolerance = 5 * time.Minute

// Verification failures. The HTTP response does not distinguish them (it
// would help an attacker iterate); the metric label does.
var (
	ErrMissing   = errors.New("signature header missing")
	ErrMalformed = errors.New("signature header malformed")
	ErrExpired   = errors.New("signature timestamp outside tolerance")
	ErrMismatch  = errors.New("signature mismatch")
	ErrReplayed  = errors.New("signature already used")
)

// NonceStore remembers signatures inside the tolerance window.
type NonceStore interface {
	// FirstUse records the nonce and reports whether it was new.
	FirstUse(ctx context.Context, nonce string, ttl time.Duration) (bool, error)
}

// Sign computes the header value for a body. Exposed for clients and tests.
func Sign(secret string, body []byte, at time.Time) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac(secret, ts, body))
}

func mac(secret, ts string, body []byte) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(ts))
	h.Write([]byte{'.'})
	h.Write(body)
	return h.Sum(nil)
}

// Verify checks a signature header against the body.
func Verify(ctx context.Context, secret, header string, body []byte, now time.Time, nonces NonceStore, tenantID string) error {
	if header == "" {
		return ErrMissing
	}
	var ts, sig string
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return ErrMalformed
		}
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || sig == "" {
		return ErrMalformed
	}
	given, err := hex.DecodeString(sig)
	if err != nil {
		return ErrMalformed
	}
	// hmac.Equal is constant-time. A plain bytes.Equal returns at the first
	// differing byte, and that timing difference is enough to recover a valid
	// MAC one byte at a time.
	if !hmac.Equal(given, mac(secret, ts, body)) {
		return ErrMismatch
	}
	// Freshness is checked after the MAC so an unauthenticated caller learns
	// nothing about the server's clock.
	if d := now.Sub(time.Unix(sec, 0)); d > Tolerance || d < -Tolerance {
		return ErrExpired
	}
	if nonces != nil {
		fresh, err := nonces.FirstUse(ctx, tenantID+":"+sig, 2*Tolerance)
		if err == nil && !fresh {
			return ErrReplayed
		}
		// A nonce-store outage degrades replay protection to the timestamp
		// window instead of rejecting every signed request.
	}
	return nil
}
