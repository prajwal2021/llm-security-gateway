package guard

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/llm-security-gateway/gateway/internal/oai"
)

// System-prompt canaries.
//
// Classifiers estimate whether a prompt is *trying* to extract the system
// prompt. A canary detects whether it *succeeded*, deterministically: a
// random token is placed at the top of the system prompt for this one
// request, and if that token ever appears in the model's output, the system
// prompt is being reproduced. There is no threshold and no false positive:
// 64 random bits do not occur by chance.
//
// The token goes at the START of the system prompt on purpose. A verbatim
// dump reaches the canary first, so in block mode the stream is cut before
// the rest of the prompt has been sent. At the end, detection would arrive
// after the leak was complete.
//
// What it does not catch: a paraphrased or translated leak, which never
// reproduces the token. It complements the classifiers; it does not replace
// them.

// CanaryPrefix starts every canary token. Tokens contain no whitespace, which
// is what lets the stream filter catch one split across chunks.
const CanaryPrefix = "llmsec-canary-"

// InjectCanary prepends a fresh canary to the request's first system (or
// developer) message and returns the token. It returns "" and changes
// nothing when the request has no system prompt: there is nothing to leak.
func InjectCanary(req *oai.ChatRequest) string {
	for i := range req.Messages {
		m := &req.Messages[i]
		if m.Role != "system" && m.Role != "developer" {
			continue
		}
		texts := m.Texts()
		if len(texts) == 0 {
			continue
		}
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "" // no entropy: skip the canary rather than use a guessable one
		}
		token := CanaryPrefix + hex.EncodeToString(b[:])
		texts[0] = "[" + token + "]\n" + texts[0]
		m.SetTexts(texts)
		return token
	}
	return ""
}
