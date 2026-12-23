package jsonwalk

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// oldFindDuplicateKey is the encoding/json Decoder.Token walk that
// findDuplicateKey replaced, kept as the reference it must agree with.
func oldFindDuplicateKey(raw []byte) (string, error) {
	return oldWalk(json.NewDecoder(bytes.NewReader(raw)))
}

func oldWalk(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return "", nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return "", err
			}
			key, ok := keyTok.(string)
			if !ok {
				return "", fmt.Errorf("expected object key, got %v", keyTok)
			}
			if seen[key] {
				return key, nil
			}
			seen[key] = true
			if dup, err := oldWalk(dec); err != nil || dup != "" {
				return dup, err
			}
		}
		_, err := dec.Token()
		return "", err
	case '[':
		for dec.More() {
			if dup, err := oldWalk(dec); err != nil || dup != "" {
				return dup, err
			}
		}
		_, err := dec.Token()
		return "", err
	}
	return "", nil
}

// TestFindDuplicateKey_MatchesDecoder: on every valid JSON document the
// byte scanner reports the same first duplicate key as the decoder walk.
func TestFindDuplicateKey_MatchesDecoder(t *testing.T) {
	if key, found, err := findDuplicateKey([]byte(`{"x":{"":1,"":2}}`)); err != nil || !found || key != "" {
		t.Fatalf("duplicate empty key: %q %v %v", key, found, err)
	}
	keys := []string{`"a"`, `"b"`, `"a"`, `"a\"b"`, `"a\\"`, `"é"`, `"é"`, `"type"`, `"tÿpe"`, `""`, `"\/"`, `"/"`}
	rng := rand.New(rand.NewSource(3))
	var gen func(depth int) string
	gen = func(depth int) string {
		switch r := rng.Intn(7); {
		case depth > 4 || r == 0:
			return []string{`1`, `-2.5e3`, `true`, `null`, `"x,}]"`, `"s\"t"`, `false`}[rng.Intn(7)]
		case r < 4:
			var parts []string
			for k := rng.Intn(5); k > 0; k-- {
				parts = append(parts, keys[rng.Intn(len(keys))]+" : "+gen(depth+1))
			}
			return "{ " + strings.Join(parts, " ,\n") + "}"
		default:
			var parts []string
			for k := rng.Intn(4); k > 0; k-- {
				parts = append(parts, gen(depth+1))
			}
			return "[" + strings.Join(parts, ",\t") + " ]"
		}
	}
	checked, oldErrors := 0, 0
	for i := 0; i < 50000; i++ {
		doc := []byte(gen(0))
		if !gjson.ValidBytes(doc) || !json.Valid(doc) {
			continue
		}
		checked++
		want, werr := oldFindDuplicateKey(doc)
		got, found, gerr := findDuplicateKey(doc)
		// checkBody blocks on either a duplicate or an error. The old walk
		// returned "" for "none", so a duplicate empty key was missed, or
		// made it lose its place and error. The scanner must block every
		// document the old walk blocked, may block more only for a
		// duplicate empty key, and names the same key otherwise.
		oldBlocks, newBlocks := want != "" || werr != nil, found || gerr != nil
		emptyDup := found && got == ""
		if oldBlocks && !newBlocks || newBlocks && !oldBlocks && !emptyDup ||
			werr == nil && want != "" && !emptyDup && want != got {
			t.Fatalf("differ on %s: old %q %v, new %q %v %v", doc, want, werr, got, found, gerr)
		}
		if werr != nil {
			oldErrors++
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d valid documents generated", checked)
	}
	t.Logf("%d documents, %d where the old walk errored", checked, oldErrors)
}

// TestTokenize_BlocksDuplicateEmptyKey: "" is a key like any other; two
// of them in one object are a duplicate and the request is refused.
func TestTokenize_BlocksDuplicateEmptyKey(t *testing.T) {
	e := newEngine(t)
	raw := []byte(`{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"tool_use","id":"t","name":"x","input":{"":"a","":"10.42.17.23"}}]}]}`)
	if _, err := Tokenize(raw, e.Tokenize); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected a duplicate-key refusal, got %v", err)
	}
}
