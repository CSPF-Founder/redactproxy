package jsonwalk

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// findDuplicateKey scans raw and returns an error naming
// the first duplicate key found within any single JSON object, at any
// nesting depth (top level, inside a message, inside a tool_use.input,
// anywhere), and whether there was one: the empty string is a valid key.
//
// This exists because of a real, confirmed divergence between gjson
// (which collectPaths uses to locate what to redact) and encoding/json
// (the standard library's own decoder, and the convention essentially
// every other JSON parser follows, almost certainly including whatever
// the real upstream API server parses the request with): given a
// duplicate key, gjson resolves to the FIRST occurrence, while
// encoding/json resolves to the LAST. A body containing
// `"messages":[...real content...],"messages":[...same real content,
// unredacted...]` gets its first (dead, overridden) copy correctly
// redacted while the second (the one an ordinary "last key wins" parser,
// and so almost certainly the real API, actually processes) reaches
// upstream in full plaintext; collectPaths never even looked at it.
//
// A normal Claude Code request can never contain a duplicate key (struct
// marshaling can't produce one), so this should never fire in ordinary
// use. This exists purely as a fail-closed backstop against a
// malformed or deliberately adversarial body, the same principle already
// applied to gzip-encoded/invalid-JSON bodies: block rather than risk a
// parser-resolution mismatch silently under-redacting.
//
// It scans raw directly rather than through encoding/json's Decoder.Token,
// which was half of the time spent on a request whose text was all cached.
// checkBody has already checked raw is valid JSON and UTF-8; keys are
// compared as encoding/json would decode them, so an escaped spelling of a
// key ("\u0061" for "a") counts as the same key.
func findDuplicateKey(raw []byte) (key string, found bool, err error) {
	// One frame per open object or array. keys holds an object's keys so
	// far; set takes over once there are many.
	type frame struct {
		obj       bool
		expectKey bool
		keys      [][]byte
		set       map[string]struct{}
	}
	var stack []frame
	i, n := 0, len(raw)
	for i < n {
		c := raw[i]
		switch c {
		case ' ', '\t', '\n', '\r', ':':
			i++
		case '{', '[':
			stack = append(stack, frame{obj: c == '{', expectKey: c == '{'})
			i++
		case '}', ']':
			if len(stack) == 0 {
				return "", false, fmt.Errorf("unexpected %q at offset %d", c, i)
			}
			stack = stack[:len(stack)-1]
			i++
		case ',':
			if len(stack) > 0 && stack[len(stack)-1].obj {
				stack[len(stack)-1].expectKey = true
			}
			i++
		case '"':
			start := i + 1
			escaped := false
			j := start
			for j < n && raw[j] != '"' {
				if raw[j] == '\\' {
					escaped = true
					j++
				}
				j++
			}
			if j >= n {
				return "", false, fmt.Errorf("unterminated string at offset %d", i)
			}
			i = j + 1
			if len(stack) == 0 || !stack[len(stack)-1].obj || !stack[len(stack)-1].expectKey {
				continue
			}
			top := &stack[len(stack)-1]
			top.expectKey = false
			key := raw[start:j]
			if escaped {
				var k string
				if err := json.Unmarshal(raw[start-1:j+1], &k); err != nil {
					return "", false, err
				}
				key = []byte(k)
			}
			if top.set != nil {
				if _, dup := top.set[string(key)]; dup {
					return string(key), true, nil
				}
				top.set[string(key)] = struct{}{}
				continue
			}
			for _, k := range top.keys {
				if bytes.Equal(k, key) {
					return string(key), true, nil
				}
			}
			top.keys = append(top.keys, key)
			if len(top.keys) > 16 {
				top.set = make(map[string]struct{}, 2*len(top.keys))
				for _, k := range top.keys {
					top.set[string(k)] = struct{}{}
				}
				top.keys = nil
			}
		default:
			// A number, true, false or null: skip to the next delimiter.
			for i < n && !endsScalar(raw[i]) {
				i++
			}
		}
	}
	return "", false, nil
}

// endsScalar reports whether c ends a number or literal.
func endsScalar(c byte) bool {
	switch c {
	case ',', ']', '}', ' ', '\t', '\n', '\r':
		return true
	}
	return false
}
