package redact

import "github.com/CSPF-Founder/redactproxy/internal/tokenstore"

// The agent gets the model's replies with the real values in them and
// sends them back as history. For most text, hiding the values again gives
// what the model wrote. For two kinds it does not:
//
//   - A "thinking" block is signed over the model's own text. It cannot be
//     rewritten, only sent as it was or with its text left out.
//   - A placeholder written another way ("tok<hex>" without its ending, in
//     capitals) comes back in its usual form.
//
// For those the original is saved, under the text the agent got.

// SaveThinking saves the original of a signed thinking block. It must be
// saved before the agent gets the signature: without the original, a block
// with a value in it can only be sent back empty.
func (e *Engine) SaveThinking(signature, restored, original string) error {
	hidden, err := e.Tokenize(original)
	if err != nil {
		return err
	}
	r := tokenstore.Reply{Original: original}
	if hidden != original {
		r.Hidden = hidden
	} else if restored == original {
		return nil // nothing in it to hide
	}
	return e.store.SaveReply(signature, restored, r, nil)
}

// SaveReply saves the original of a text in a reply, or of a string in a
// tool call.
func (e *Engine) SaveReply(restored, original string) error {
	if restored == original {
		return nil
	}
	hidden, err := e.Tokenize(restored)
	if err != nil || hidden == original {
		return err
	}
	return e.store.SaveReply("", restored, tokenstore.Reply{Original: original}, func(old tokenstore.Reply) bool {
		return e.Detokenize(old.Original) != restored
	})
}

// Reply returns what the model wrote for text, a part of one of its
// replies as the agent sends it back. Not so if a placeholder in it was
// removed since: the value would then have two.
func (e *Engine) Reply(text string) (original string, ok bool) {
	r, ok := e.store.LookupReply("", text)
	if !ok || e.Detokenize(r.Original) != text {
		return "", false
	}
	return r.Original, true
}

// Thinking returns the text to send for a signed thinking block the agent
// sends back as text: what the model wrote, or nothing, which the API
// takes too, if that has a value in it which must be hidden. The latter is
// one only recognized since, or of a block whose original is not here.
func (p *Pass) Thinking(signature, text string) (out string, emptied bool, err error) {
	if text == "" {
		return "", false, nil
	}
	original, want := text, text
	if r, ok := p.e.store.LookupReply(signature, text); ok {
		original, want = r.Original, r.Original
		if r.Hidden != "" {
			want = r.Hidden
		}
	}
	hidden, err := p.Tokenize(original)
	if err != nil {
		return "", false, err
	}
	if hidden != want {
		return "", true, nil
	}
	return original, false, nil
}
