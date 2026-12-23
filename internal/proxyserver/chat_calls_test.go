package proxyserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// Two calls that share index 0 stay two calls; one with no arguments keeps
// its empty string.
func TestProxy_ChatStream_CallsSharingAnIndexAndEmptyArguments(t *testing.T) {
	const email = "bob@acmecorp-fixture.com"
	_, got := chatStreamCase(t, email, func(tok string) []string {
		return []string{
			chatFrame(`{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"f","arguments":""}}]}`, ""),
			chatFrame(`{"tool_calls":[{"index":0,"function":{"arguments":"{\"x\":\"`+tok[:9]+`"}}]}`, ""),
			chatFrame(`{"tool_calls":[{"index":0,"function":{"arguments":"`+tok[9:]+`\"}"}}]}`, ""),
			chatFrame(`{"tool_calls":[{"index":0,"id":"b","type":"function","function":{"name":"g","arguments":"{\"y\":2}"}}]}`, ""),
			chatFrame(`{"tool_calls":[{"index":1,"id":"c","type":"function","function":{"name":"h","arguments":""}}]}`, ""),
			chatFrame(`{}`, "tool_calls"), "data: [DONE]\n\n",
		}
	})
	args, last := map[string]string{}, map[int64]string{}
	sawEmpty := false
	for _, f := range got {
		gjson.Get(f, "choices.0.delta.tool_calls").ForEach(func(_, c gjson.Result) bool {
			i := c.Get("index").Int()
			if id := c.Get("id").String(); id != "" {
				last[i] = id
			}
			a := c.Get("function.arguments")
			if last[i] == "c" && a.Exists() {
				sawEmpty = true
			}
			args[last[i]] += a.String()
			return true
		})
	}
	if args["a"] != `{"x":"`+email+`"}` || args["b"] != `{"y":2}` || args["c"] != "" || !sawEmpty {
		t.Errorf("args = %q, empty string kept = %v\n%s", args, sawEmpty, strings.Join(got, "\n"))
	}
}

// JSON a server labels text/plain is restored like any other.
func TestProxy_JSONLabelledTextRestored(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":`+gjson.GetBytes(b, "messages.0.content").Raw+`}}]}`)
	}))
	defer up.Close()
	ts := proxyTo(t, up.URL)
	resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"bob@acmecorp-fixture.com"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), "bob@acmecorp-fixture.com") {
		t.Errorf("got %s", b)
	}
}
