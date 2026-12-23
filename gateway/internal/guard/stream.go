package guard

import (
	"regexp"
	"strings"
)

// secretPatterns match credentials that should never leave in a model
// response. Every pattern is whitespace-free by construction: that is the
// property the stream filter's hold-back rule depends on.
var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"stripe_live_key", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}\b`)},
	{"api_secret_key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
}

// MaskSecrets replaces credential-shaped substrings and reports how many.
func MaskSecrets(text string) (string, int) {
	n := 0
	for _, p := range secretPatterns {
		if !p.re.MatchString(text) {
			continue
		}
		text = p.re.ReplaceAllStringFunc(text, func(string) string {
			n++
			return "[[REDACTED:" + p.name + "]]"
		})
	}
	return text, n
}

// maxHold bounds how much text the filter will sit on while waiting for a
// word boundary. A single "word" longer than this is released as is: latency
// of the stream must not depend on the model eventually emitting a space.
const maxHold = 512

// StreamFilter applies output guards to a response that arrives in arbitrary
// fragments.
//
// The problem: a placeholder like "[[EMAIL_ADDRESS_1]]" or a secret like
// "AKIAIOSFODNN7EXAMPLE" can be split across SSE chunks ("[[EMAIL_ADD" +
// "RESS_1]]"). Filtering chunk by chunk would miss it; buffering the whole
// response would destroy streaming.
//
// The rule used here: both kinds of token contain no whitespace, so text is
// safe to release up to the last whitespace seen. Only the trailing
// unfinished word is held back. Added latency is at most one word, and no
// token can straddle a release boundary.
type StreamFilter struct {
	vault       *Vault
	maskSecrets bool
	canary      string
	pending     []byte

	// Masked counts secrets masked so far.
	Masked int
	// Leaked is set once the system-prompt canary has been seen in the output.
	Leaked bool
}

// NewStreamFilter builds a filter. vault may be nil (no rehydration); canary
// may be empty (no system-prompt leak detection).
func NewStreamFilter(vault *Vault, maskSecrets bool, canary string) *StreamFilter {
	return &StreamFilter{vault: vault, maskSecrets: maskSecrets, canary: canary}
}

// Write feeds a fragment. It returns the text that is now safe to send to the
// client, and the same text as it should be recorded (secrets masked, PII
// still as placeholders). Either may be empty.
func (f *StreamFilter) Write(fragment string) (client, record string) {
	if f.vault == nil && !f.maskSecrets && f.canary == "" {
		return fragment, fragment // nothing to guard: add no latency at all
	}
	f.pending = append(f.pending, fragment...)
	cut := lastWhitespace(f.pending) + 1
	if cut == 0 {
		if len(f.pending) < maxHold {
			return "", ""
		}
		cut = len(f.pending)
	}
	ready := string(f.pending[:cut])
	f.pending = append(f.pending[:0], f.pending[cut:]...)
	return f.apply(ready)
}

// Flush releases whatever is still held. Call it once, at end of stream.
func (f *StreamFilter) Flush() (client, record string) {
	if len(f.pending) == 0 {
		return "", ""
	}
	ready := string(f.pending)
	f.pending = f.pending[:0]
	return f.apply(ready)
}

func (f *StreamFilter) apply(text string) (client, record string) {
	if f.canary != "" && strings.Contains(text, f.canary) {
		f.Leaked = true
		text = strings.ReplaceAll(text, f.canary, "[[REDACTED:system_prompt_canary]]")
	}
	if f.maskSecrets {
		var n int
		text, n = MaskSecrets(text)
		f.Masked += n
	}
	record = text
	client = text
	if f.vault != nil {
		client = f.vault.Rehydrate(text)
	}
	return client, record
}

// lastWhitespace returns the index of the last ASCII whitespace byte, or -1.
// Cutting after an ASCII byte can never split a multi-byte UTF-8 sequence.
func lastWhitespace(b []byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		switch b[i] {
		case ' ', '\n', '\t', '\r':
			return i
		}
	}
	return -1
}

// FilterAll runs a complete (non-streamed) text through the same guards.
func FilterAll(vault *Vault, maskSecrets bool, text string) (client, record string, masked int) {
	f := NewStreamFilter(vault, maskSecrets, "")
	f.pending = []byte(text)
	client, record = f.Flush()
	return client, record, f.Masked
}
