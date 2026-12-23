package jsonwalk

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tidwall/gjson"
)

// manyMessages is a conversation of n messages: text, tool calls and tool
// results, as an agent sends them.
func manyMessages(t testing.TB, n int, chat bool) []byte {
	t.Helper()
	pad := strings.Repeat("some ordinary output line\n", 60)
	msgs := make([]any, 0, n)
	for i := range n {
		text := fmt.Sprintf("host-%d %s", i, pad)
		args := map[string]any{"command": "ssh host-" + fmt.Sprint(i), "password": "x"}
		raw, _ := json.Marshal(args)
		switch {
		case i%2 == 0 && chat:
			msgs = append(msgs, map[string]any{"role": "assistant", "content": text, "tool_calls": []any{map[string]any{"id": "c", "type": "function", "function": map[string]any{"name": "bash", "arguments": string(raw)}}}})
		case chat:
			msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": "c", "content": text})
		case i%2 == 0:
			msgs = append(msgs, map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": text}, map[string]any{"type": "tool_use", "id": "t", "name": "bash", "input": args}}})
		default:
			msgs = append(msgs, map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t", "content": []any{map[string]any{"type": "text", "text": text}}}}})
		}
	}
	body, err := json.Marshal(map[string]any{"model": "m", "max_tokens": 5, "messages": msgs})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func walkTime(t testing.TB, n int, chat bool) time.Duration {
	body := manyMessages(t, n, chat)
	calls := 0
	tf := countingTF(&calls)
	walk := TokenizeWith
	if chat {
		walk = TokenizeChatWith
	}
	best := time.Hour
	for range 3 {
		start := time.Now()
		if _, err := walk(body, tf, Options{Field: func(_, v string) (string, error) { return tf(v) }}); err != nil {
			t.Fatal(err)
		}
		best = min(best, time.Since(start))
	}
	return best
}

// TestWalk_ManyMessages: four times the messages take about four times as
// long, not sixteen.
func TestWalk_ManyMessages(t *testing.T) {
	for _, chat := range []bool{false, true} {
		small, large := walkTime(t, 500, chat), walkTime(t, 2000, chat)
		t.Logf("chat=%v: 500 messages %v, 2000 messages %v", chat, small, large)
		if large > 9*max(small, 2*time.Millisecond) {
			t.Errorf("chat=%v: 500 messages took %v, 2000 took %v", chat, small, large)
		}
	}
}

// The indexed lookup finds what a plain Get finds, at the same place.
func TestSubtreeGetter_SameAsGet(t *testing.T) {
	raw := []byte(`{"a.b":{"c":1},"messages":[{"content":"x","0":"zero"},{"content":[{"text":"t1"},{"text":"t2","input":{"0":["p",{"q":"r"}],"k.d":"dot","é":"u"}}]},7,null,[],["y",["z"]]],
 "requests":[{"params":{"messages":[{"content":"b0"},{"content":[{"text":"b1"}]}]}},{"params":{"messages":[{"content":"c0"}]}}],"system":"s","n":{"0":"obj"}}`)
	root := gjson.ParseBytes(raw)
	get := newSubtreeGetter(raw, root)
	for range 2 { // the second time from the index
		for _, p := range []string{
			"system", "messages", "messages.0", "messages.0.content", "messages.0.0", "messages.1.content.0.text", "messages.1.content.1.text",
			"messages.1.content.1.input", "messages.1.content.1.input.0.0", "messages.1.content.1.input.0.1.q", `messages.1.content.1.input.k\.d`, "messages.1.content.1.input.é",
			"messages.2", "messages.3", "messages.4", "messages.4.0", "messages.5.1.0", "messages.6", "messages.99.content", "messages.-1", "messages.01", "messages.x",
			"messages.1.content.#", "messages.#.content", "requests.0.params.messages.1.content.0.text", "requests.1.params.messages.0.content", "n.0", `a\.b.c`, "nope.1.2", "",
		} {
			got, want := get(p), root.Get(p)
			if got.Raw != want.Raw || got.Type != want.Type || got.String() != want.String() {
				t.Errorf("%q: got %q, want %q", p, got.Raw, want.Raw)
			}
			if got.Raw != "" && !matchesAt(raw, got.Index, got.Raw) && matchesAt(raw, want.Index, want.Raw) {
				t.Errorf("%q: index %d does not hold %q", p, got.Index, got.Raw)
			}
		}
	}
}
