package events

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/twmb/franz-go/pkg/kgo"
)

func TestTruncateNeverSplitsARune(t *testing.T) {
	for _, s := range []string{
		strings.Repeat("a", MaxText+10),
		strings.Repeat("é", MaxText), // 2-byte runes
		strings.Repeat("語", MaxText), // 3-byte runes
		strings.Repeat("😀", MaxText), // 4-byte runes
		"a" + strings.Repeat("😀", MaxText),
	} {
		got := Truncate(s)
		if len(got) > MaxText || !utf8.ValidString(got) || !strings.HasPrefix(s, got) {
			t.Fatalf("len=%d valid=%v prefix=%v", len(got), utf8.ValidString(got), strings.HasPrefix(s, got))
		}
		if len(got) < MaxText-3 {
			t.Fatalf("cut %d bytes more than a rune boundary requires", MaxText-len(got))
		}
	}
	if Truncate("short") != "short" || TruncateTo("héllo", 2) != "h" || TruncateTo("abc", 0) != "" {
		t.Fatal("edge cases")
	}
}

func TestHeaderCarrierRoundTrip(t *testing.T) {
	rec := &kgo.Record{Headers: []kgo.RecordHeader{{Key: "schema_version", Value: []byte("1")}}}
	c := headerCarrier{rec}
	c.Set("traceparent", "00-abc-def-01")
	if c.Get("traceparent") != "00-abc-def-01" || c.Get("schema_version") != "1" || c.Get("missing") != "" {
		t.Fatalf("carrier get: %+v", rec.Headers)
	}
	if got := strings.Join(c.Keys(), ","); got != "schema_version,traceparent" {
		t.Fatalf("keys %q", got)
	}
	if len(rec.Headers) != 2 {
		t.Fatal("Set must append to the underlying record")
	}
}

func TestNoopPublisherIsSafe(t *testing.T) {
	var p Publisher = Noop{}
	p.Publish(t.Context(), &Interaction{})
	if err := p.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
