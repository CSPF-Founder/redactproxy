package redact

// Pass is one walk over a request's texts. A value can be learned halfway:
// a password from the label beside it in the fifth message, a domain from
// a URL. The same value in the first message was read before that and left
// as it was. Left at that, it would be sent once, and the first message
// would change with the next request, which the provider's prompt cache
// takes for a new conversation. So the caller walks the request again
// while Stale says that it would come out differently.
type Pass struct {
	e     *Engine
	adds  uint64
	texts []string
}

// MaxPasses bounds the walks over one request. The second replaces what
// the first learned; a third is needed only if the second learns more.
const MaxPasses = 3

func (e *Engine) NewPass() *Pass { return &Pass{e: e, adds: e.store.AddCount()} }

// Tokenize is Engine.Tokenize.
func (p *Pass) Tokenize(text string) (string, error) {
	p.texts = append(p.texts, text)
	return p.e.Tokenize(text)
}

// TokenizeField is Engine.TokenizeField.
func (p *Pass) TokenizeField(name, value string) (string, error) {
	p.texts = append(p.texts, value)
	return p.e.TokenizeField(name, value)
}

// Stale reports whether a text of this pass would come out differently
// now. It costs nothing unless a value was added since the pass began, and
// then a look into the cache per text.
func (p *Pass) Stale() bool {
	if p.e.store.AddCount() == p.adds {
		return false
	}
	for _, text := range p.texts {
		if p.e.stale(text) {
			return true
		}
	}
	return false
}

// stale reports whether the cached result for text, if there is one, no
// longer holds; see tokenizeKept for the rules.
func (e *Engine) stale(text string) bool {
	gen, labelVer := e.gen.Load()+e.store.DeleteCount(), e.store.LabelOnlyVersion()
	cached, ver, kept, ok := e.cache.get(text, gen)
	if !ok {
		return false // a secret found by its field's name, or more text than the cache holds
	}
	if e.anyKnownNow(kept) {
		return true
	}
	if ver != labelVer {
		if e.knownAddedSinceIn(text, ver) || e.knownAddedInBase64(text, ver) {
			return true
		}
		e.cache.put(text, cached, kept, gen, labelVer) // looked at; the next request need not
	}
	return false
}
