package guard

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzStreamFilter: for any text and any way of cutting it into fragments,
// the streamed output equals the output of filtering the text in one piece.
// This is the invariant that makes the stream filter safe to put in front of
// a model whose tokenisation we do not control.
func FuzzStreamFilter(f *testing.F) {
	f.Add("contact [[EMAIL_ADDRESS_1]] key AKIAIOSFODNN7EXAMPLE end", uint16(3), uint8(7))
	f.Add("ünïcödé 😀 sk-proj-abcdefghijklmnopqrstuvwxyz012345\n[[PERSON_2]]", uint16(1), uint8(2))
	f.Add(strings.Repeat("x", 600)+" tail", uint16(64), uint8(1))
	f.Add("[[EMAIL_ADDRESS_1]][[EMAIL_ADDRESS_1]] [[ [[EMAIL", uint16(2), uint8(5))

	vault := NewVault()
	vault.Redact("alice@example.com Bob Stone", []Entity{
		{Type: "EMAIL_ADDRESS", Start: 0, End: 17}, {Type: "PERSON", Start: 18, End: 27}})

	f.Fuzz(func(t *testing.T, text string, step uint16, jitter uint8) {
		// A hold longer than maxHold is released early by design, so the
		// invariant is stated for text whose words fit in the hold.
		for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
			if len(w) >= maxHold {
				t.Skip()
			}
		}
		wantClient, wantRecord, wantMasked := FilterAll(vault, true, text)

		sf := NewStreamFilter(vault, true, "")
		var client, record strings.Builder
		size := int(step)%17 + 1
		for i, rest := 0, text; rest != ""; i++ {
			n := (size+i*int(jitter))%23 + 1
			if n > len(rest) {
				n = len(rest)
			}
			c, r := sf.Write(rest[:n])
			client.WriteString(c)
			record.WriteString(r)
			rest = rest[n:]
		}
		c, r := sf.Flush()
		client.WriteString(c)
		record.WriteString(r)

		if client.String() != wantClient || record.String() != wantRecord || sf.Masked != wantMasked {
			t.Fatalf("fragmentation changed the result\n text %q\n  got %q\n want %q", text, client.String(), wantClient)
		}
		if strings.Contains(record.String(), "alice@example.com") {
			t.Fatalf("raw PII in the recorded form: %q", record.String())
		}
	})
}

// FuzzVaultRedact: arbitrary spans (out of range, overlapping, reversed) never
// panic, never corrupt UTF-8, and redaction is reversible.
func FuzzVaultRedact(f *testing.F) {
	f.Add("naïve 😀 mail bob@example.com now", 13, 28, 0, 5)
	f.Add("short", -3, 99, 4, 2)
	f.Add("", 0, 0, 0, 0)
	f.Fuzz(func(t *testing.T, text string, s1, e1, s2, e2 int) {
		if !utf8.ValidString(text) || strings.Contains(text, "[[") {
			t.Skip() // placeholders in the input are a different property (see below)
		}
		v := NewVault()
		out := v.Redact(text, []Entity{{Type: "A", Start: s1, End: e1}, {Type: "B", Start: s2, End: e2}})
		if !utf8.ValidString(out) {
			t.Fatalf("redaction produced invalid UTF-8 from %q", text)
		}
		if back := v.Rehydrate(out); back != text {
			t.Fatalf("not reversible: %q -> %q -> %q", text, out, back)
		}
	})
}
