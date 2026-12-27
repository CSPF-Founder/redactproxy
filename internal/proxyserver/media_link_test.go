package proxyserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

func TestProxy_MediaLinkWithClientDataRefused(t *testing.T) {
	const bad, good = "https://portal.acmecorp-fixture.com/x.png", "https://raw.githubusercontent.com/o/r/x.png"
	const chatPath, msgPath = "/v1/chat/completions", "/v1/messages"
	chat := func(part string) string {
		return `{"model":"m","messages":[{"role":"user","content":[` + part + `]}]}`
	}
	msg := func(block string) string {
		return `{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[` + block + `]}]}`
	}
	src := func(typ, link string) string {
		return `{"type":"` + typ + `","source":{"type":"url","url":"` + link + `"}}`
	}
	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"chat image":         {chatPath, chat(`{"type":"image_url","image_url":{"url":"` + bad + `"}}`), 400},
		"chat image, string": {chatPath, chat(`{"type":"image_url","image_url":"` + bad + `"}`), 400},
		"chat image, IP":     {chatPath, chat(`{"type":"image_url","image_url":{"url":"http://10.20.30.40/x.png"}}`), 400},
		"chat video":         {chatPath, chat(`{"type":"video_url","video_url":{"url":"` + bad + `"}}`), 400},
		"chat audio link":    {chatPath, chat(`{"type":"input_audio","input_audio":{"data":"` + bad + `","format":"wav"}}`), 400},
		"chat file link":     {chatPath, chat(`{"type":"file","file":{"file_data":"` + bad + `"}}`), 400},
		"second image":       {chatPath, chat(`{"type":"image_url","image_url":{"url":"` + good + `"}},{"type":"image_url","image_url":{"url":"` + bad + `"}}`), 400},
		"image":              {msgPath, msg(src("image", bad)), 400},
		"document":           {msgPath, msg(src("document", bad)), 400},
		"in a tool result":   {msgPath, msg(`{"type":"tool_result","tool_use_id":"t","content":[` + src("image", bad) + `]}`), 400},
		"in a batch":         {"/v1/messages/batches", `{"requests":[{"custom_id":"1","params":` + msg(src("image", bad)) + `}]}`, 400},

		"chat image, allowed host": {chatPath, chat(`{"type":"image_url","image_url":{"url":"` + good + `"}}`), 200},
		"chat image, attached":     {chatPath, chat(`{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}`), 200},
		"chat audio, attached":     {chatPath, chat(`{"type":"input_audio","input_audio":{"data":"UklGRiQAAABXQVZF","format":"wav"}}`), 200},
		"image, allowed host":      {msgPath, msg(src("image", good)), 200},
		"image, attached":          {msgPath, msg(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}`), 200},
		"link in text":             {msgPath, msg(`{"type":"text","text":"see ` + bad + `"}`), 200},
	} {
		t.Run(name, func(t *testing.T) {
			var sent string
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				sent = string(b)
				_, _ = io.WriteString(w, `{}`)
			}))
			defer up.Close()
			store, err := tokenstore.Open(filepath.Join(t.TempDir(), "tokens.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			u, _ := url.Parse(up.URL)
			// Every kind of media is allowed: New blocks none by itself.
			ts := httptest.NewServer(New(Config{Upstream: u, Engine: redact.New(store, redact.DefaultDetectors()...)}))
			defer ts.Close()
			resp, err := http.Post(ts.URL+c.path, "application/json", strings.NewReader(c.body))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			answer, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, c.want, answer)
			}
			if strings.Contains(sent, "acmecorp") || strings.Contains(sent, "10.20.30.40") {
				t.Errorf("sensitive data sent: %s", sent)
			}
			if c.want == 400 && (sent != "" || !strings.Contains(string(answer), "the link holds sensitive data")) {
				t.Errorf("sent %q, answered %s", sent, answer)
			}
		})
	}
}
