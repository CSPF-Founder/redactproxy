package redact

import (
	"container/list"
	"crypto/sha256"
	"sync"
)

// tokenizeCacheMaxBytes and tokenizeCacheMaxEntries bound memory in a
// long-running engagement. Every request resends the whole history in
// order, so once the history no longer fits, least-recently-used
// eviction drops each entry just before it is needed again and every
// request rescans everything: a cap of 4096 entries went from all hits
// at 4,000 strings to none at 4,200. The cap is therefore set by size,
// far above one session's history (a 1 MB request holds about 2,000
// strings), with an entry count as well so tiny strings cannot grow the
// index without bound.
const (
	tokenizeCacheMaxBytes   = 256 << 20
	tokenizeCacheMaxEntries = 1 << 18
)

// tokenizeCacheEntryOverhead approximates an entry's memory beyond its
// strings: the list element, the map slot, the key and the struct.
const tokenizeCacheEntryOverhead = 160

// tokenizeCacheKey is a content hash, not the raw text itself,
// deliberately, so a cache entry never pins a large input string's
// backing array in memory for longer than the call that produced it
// needs it. SHA-256 over correctness-only usage (never used as a
// security boundary), chosen for zero extra dependency (stdlib) and
// negligible cost relative to running ~40 regex detectors over the same
// bytes.
type tokenizeCacheKey [sha256.Size]byte

// tokenizeCache is a bounded LRU from (hash of input text) to its
// Tokenize() output, each entry additionally tagged with the engine
// generation it was computed under. See Engine.Tokenize's doc comment
// for why this is safe: Tokenize is a pure function of (text, detector
// set, allow-patterns), as TestTokenize_DeterministicAcrossManyRuns confirms,
// so the SAME text under the SAME rule configuration always produces
// the SAME output, making content-addressed caching sound as long as a
// lookup only ever accepts an entry computed under the CURRENT
// configuration.
//
// The generation tag, not a bare clear() call, is what actually
// guarantees that: Engine.SetDetectors/SetAllowPatterns swap an
// atomic.Pointer and bump Engine.gen as two separate operations, not
// one atomic step, so a clear()-only scheme has a real window where a
// concurrent Tokenize call's cache lookup can still hit a pre-swap
// entry after the pointer swap has already logically taken effect,
// serving a result computed under a just-disabled category as if it
// were still current, right at the moment an operator enabled that
// category specifically to close a gap. Comparing generations closes
// the window regardless of Store/clear ordering; see get/put's own doc
// comments for why tagging (not timing) is the actual correctness
// mechanism; clear() is still called too, but now purely for
// cache-memory hygiene, not correctness.
//
// Real payoff: Claude Code resends the full conversation history on
// every request (a stateless chat API has no other way to give the
// model prior context), so by turn N of a session, roughly (N-1)/N of
// the total text being scanned is byte-identical to a previous call;
// the system prompt and CLAUDE.md note alone repeat on literally every
// single request. Without this cache, all ~40 detectors re-scan every
// one of those unchanged bytes on every turn, for the entire life of
// the session, for content already known to produce a specific,
// unchanging result.
type tokenizeCache struct {
	mu    sync.Mutex
	ll    *list.List // front = most recently used
	items map[tokenizeCacheKey]*list.Element
	bytes int // sum of entrySize over the entries
}

type tokenizeCacheEntry struct {
	key   tokenizeCacheKey
	value string
	// kept lists the path-segment domains value left as plain text; see
	// Engine.anyKnownNow.
	kept []string
	gen  uint64
	// labelVer is the store's label-only version the value was computed
	// under; see Engine.Tokenize for how a newer one is handled.
	labelVer uint64
}

func newTokenizeCache() *tokenizeCache {
	return &tokenizeCache{
		ll:    list.New(),
		items: make(map[tokenizeCacheKey]*list.Element),
	}
}

func (en *tokenizeCacheEntry) size() int {
	n := tokenizeCacheEntryOverhead + len(en.value)
	for _, k := range en.kept {
		n += len(k) + 16
	}
	return n
}

// get returns a hit only if the cached entry's generation matches gen;
// see Engine's gen field doc comment for why a bare text->value cache
// without this check has a real race with a live SetDetectors/
// SetAllowPatterns reload, and why comparing generations (not just
// calling clear() at reload time) is what actually closes it.
func (c *tokenizeCache) get(text string, gen uint64) (value string, labelVer uint64, kept []string, ok bool) {
	key := sha256.Sum256([]byte(text))
	c.mu.Lock()
	defer c.mu.Unlock()
	el, found := c.items[key]
	if !found {
		return "", 0, nil, false
	}
	entry := el.Value.(*tokenizeCacheEntry)
	if entry.gen != gen {
		return "", 0, nil, false // stale generation -- treat as a miss, not an error
	}
	c.ll.MoveToFront(el)
	return entry.value, entry.labelVer, entry.kept, true
}

func (c *tokenizeCache) put(text, value string, kept []string, gen, labelVer uint64) {
	key := sha256.Sum256([]byte(text))
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		entry := el.Value.(*tokenizeCacheEntry)
		c.bytes -= entry.size()
		entry.value, entry.kept, entry.gen, entry.labelVer = value, kept, gen, labelVer
		c.bytes += entry.size()
		c.ll.MoveToFront(el)
	} else {
		entry := &tokenizeCacheEntry{key: key, value: value, kept: kept, gen: gen, labelVer: labelVer}
		c.items[key] = c.ll.PushFront(entry)
		c.bytes += entry.size()
	}
	// Never evict the entry just stored, however large it is.
	for c.ll.Len() > 1 && (c.ll.Len() > tokenizeCacheMaxEntries || c.bytes > tokenizeCacheMaxBytes) {
		oldest := c.ll.Back()
		entry := oldest.Value.(*tokenizeCacheEntry)
		c.ll.Remove(oldest)
		delete(c.items, entry.key)
		c.bytes -= entry.size()
	}
}

// clear drops every cached entry, called whenever the active detector
// set or allow-pattern list changes, since an entry computed under the
// old configuration may no longer be correct for text that hasn't
// changed a single byte.
func (c *tokenizeCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.items = make(map[tokenizeCacheKey]*list.Element)
	c.bytes = 0
}

func (c *tokenizeCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}
