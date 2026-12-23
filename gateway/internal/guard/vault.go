package guard

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Entity is a PII span reported by the detector. Start and End are Unicode
// code point offsets (Python string indexes), half-open.
type Entity struct {
	Type  string  `json:"type"`
	Start int     `json:"start"`
	End   int     `json:"end"`
	Score float64 `json:"score"`
}

// Vault maps PII values to placeholders for the lifetime of ONE request.
//
// The upstream model sees "[[EMAIL_ADDRESS_1]]" instead of the address; the
// vault remembers the pairing so the response can be rehydrated on the way
// back. It lives on the request's stack and is never written anywhere, so
// there is no table of customer PII to protect, rotate or leak.
//
// Numbering is by first appearance in the conversation. Clients resend the
// whole history every turn, and history is prefix-stable, so the same value
// gets the same placeholder on every turn of a session without any
// server-side session state.
type Vault struct {
	byValue map[string]string
	byToken map[string]string
	counter map[string]int
	counts  map[string]int // entity type -> occurrences redacted
}

// NewVault returns an empty vault.
func NewVault() *Vault {
	return &Vault{
		byValue: map[string]string{},
		byToken: map[string]string{},
		counter: map[string]int{},
		counts:  map[string]int{},
	}
}

// Len is the number of distinct values held.
func (v *Vault) Len() int { return len(v.byValue) }

// Counts returns occurrences redacted per entity type.
func (v *Vault) Counts() map[string]int { return v.counts }

func (v *Vault) token(typ, value string) string {
	if tok, ok := v.byValue[value]; ok {
		return tok
	}
	v.counter[typ]++
	tok := fmt.Sprintf("[[%s_%d]]", typ, v.counter[typ])
	v.byValue[value] = tok
	v.byToken[tok] = value
	return tok
}

// Redact replaces each entity span in text with its placeholder.
//
// Offsets are code points, Go strings are bytes: "naïve" is 5 code points but
// 6 bytes. Slicing the string directly with detector offsets would cut
// multi-byte characters in half and shift every later span, so the text is
// indexed as runes. Spans that are out of range or overlap an earlier span are
// skipped rather than trusted.
func (v *Vault) Redact(text string, ents []Entity) string {
	if len(ents) == 0 {
		return text
	}
	runes := []rune(text)
	sorted := append([]Entity(nil), ents...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Start < sorted[j].Start })

	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, e := range sorted {
		if e.Start < pos || e.End <= e.Start || e.End > len(runes) {
			continue
		}
		b.WriteString(string(runes[pos:e.Start]))
		b.WriteString(v.token(e.Type, string(runes[e.Start:e.End])))
		v.counts[e.Type]++
		pos = e.End
	}
	b.WriteString(string(runes[pos:]))
	return b.String()
}

// minKnownLen stops ReplaceKnown from substituting very short values: a
// two-letter "PERSON" hit would otherwise be replaced inside unrelated words.
const minKnownLen = 4

// ReplaceKnown replaces every literal occurrence of an already-vaulted value.
//
// It exists for the messages the detector did not scan. An assistant turn in
// the history was rehydrated before the client saw it, so it contains the raw
// value again; without this pass the PII that was hidden in the user turn
// would go upstream inside the assistant turn that quoted it.
func (v *Vault) ReplaceKnown(text string) string {
	if len(v.byValue) == 0 {
		return text
	}
	values := make([]string, 0, len(v.byValue))
	for val := range v.byValue {
		if len(val) >= minKnownLen {
			values = append(values, val)
		}
	}
	if len(values) == 0 {
		return text
	}
	// Longest first: strings.Replacer tries pairs in argument order, and
	// "john.doe@example.com" must win over "john".
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	pairs := make([]string, 0, len(values)*2)
	for _, val := range values {
		pairs = append(pairs, val, v.byValue[val])
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

var placeholderRE = regexp.MustCompile(`\[\[[A-Z][A-Z0-9_]*_\d+\]\]`)

// Rehydrate puts original values back in place of placeholders. A placeholder
// the vault does not know (the model invented one) is left as is.
func (v *Vault) Rehydrate(text string) string {
	if len(v.byToken) == 0 || !strings.Contains(text, "[[") {
		return text
	}
	return placeholderRE.ReplaceAllStringFunc(text, func(tok string) string {
		if val, ok := v.byToken[tok]; ok {
			return val
		}
		return tok
	})
}
