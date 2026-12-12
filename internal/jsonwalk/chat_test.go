package jsonwalk

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// chatBody is a request in the shape OpenCode sends to a Chat Completions
// provider: system prompt as a message, an assistant turn with reasoning
// and a tool call, the tool's result, and z.ai's tool_stream flag.
const chatBody = `{"model":"glm-4.6","max_tokens":131072,"messages":[` +
	`{"role":"system","content":"cwd: /home/dev/acme-portal"},` +
	`{"role":"user","content":"fix the login page"},` +
	`{"role":"assistant","content":"","reasoning_content":"look at login","tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"filePath\":\"/home/dev/login.ts\"}"}}]},` +
	`{"role":"tool","tool_call_id":"call_1","content":"file body"}` +
	`],"tools":[{"type":"function","function":{"name":"read","description":"Read a file","parameters":{"type":"object"}}}],` +
	`"stream":true,"stream_options":{"include_usage":true},"tool_stream":true}`

func TestTokenizeChat_WalksEveryTextFieldAndNothingElse(t *testing.T) {
	out, err := TokenizeChat([]byte(chatBody), markTransform)
	if err != nil {
		t.Fatal(err)
	}
	r := gjson.Parse(mustPretty(t, out))
	for path, want := range map[string]string{
		"messages.0.content":                         "TOK:cwd: /home/dev/acme-portal",
		"messages.1.content":                         "TOK:fix the login page",
		"messages.2.reasoning_content":               "TOK:look at login",
		"messages.3.content":                         "TOK:file body",
		"messages.2.tool_calls.0.function.arguments": `{"TOK:filePath":"TOK:/home/dev/login.ts"}`,
		"messages.2.tool_calls.0.id":                 "call_1",
		"messages.2.tool_calls.0.function.name":      "read",
		"messages.3.tool_call_id":                    "call_1",
		"messages.0.role":                            "system",
		"model":                                      "glm-4.6",
		"tools.0.function.description":               "TOK:Read a file",
	} {
		if got := r.Get(path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	// The empty assistant content still goes through tf, which marks it.
	if got := r.Get("messages.2.content").String(); got != "TOK:" {
		t.Errorf("empty content = %q", got)
	}
	// Everything outside the walked values keeps its exact bytes: the
	// tools array and the trailing fields are an unchanged suffix.
	tail := `"tools":[{"type":"function","function":{"name":"read","description":"TOK:Read a file","parameters":{"type":"object"}}}],"stream":true,"stream_options":{"include_usage":true},"tool_stream":true}`
	if !bytes.HasSuffix(out, []byte(tail)) {
		t.Errorf("bytes outside the messages changed:\n%s", out)
	}
}

func TestTokenizeChat_ContentPartsAndNames(t *testing.T) {
	in := `{"messages":[{"role":"user","name":"Jane Roe","content":[{"type":"text","text":"hello"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]},` +
		`{"role":"function","name":"lookup","content":"result"}]}`
	out, err := TokenizeChat([]byte(in), markTransform)
	if err != nil {
		t.Fatal(err)
	}
	r := gjson.ParseBytes(out)
	for path, want := range map[string]string{
		"messages.0.name":                    "TOK:Jane Roe",
		"messages.0.content.0.text":          "TOK:hello",
		"messages.0.content.1.image_url.url": "data:image/png;base64,AAAA",
		"messages.1.name":                    "lookup",
		"messages.1.content":                 "TOK:result",
	} {
		if got := r.Get(path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func TestTokenizeChat_BlocksWhatItDoesNotKnow(t *testing.T) {
	for name, body := range map[string]string{
		"invalid JSON":           `{"messages":[`,
		"duplicate key":          `{"messages":[],"messages":[]}`,
		"not an object":          `[1]`,
		"metadata":               `{"messages":[],"metadata":{"k":"v"}}`,
		"user not a string":      `{"messages":[],"user":{"id":"x"}}`,
		"response_format extra":  `{"messages":[],"response_format":{"type":"json_schema","json_schema":{"name":"n","examples":["x"]}}}`,
		"response_format type":   `{"messages":[],"response_format":{"type":"grammar"}}`,
		"file part extra field":  `{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","note":"x"}}]}]}`,
		"extra_content other":    `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"n","arguments":"{}"},"extra_content":{"other":{}}}]}]}`,
		"unknown message field":  `{"messages":[{"role":"user","content":"x","extra":"y"}]}`,
		"unknown role":           `{"messages":[{"role":"narrator","content":"x"}]}`,
		"missing role":           `{"messages":[{"content":"x"}]}`,
		"text part extra field":  `{"messages":[{"role":"user","content":[{"type":"text","text":"x","note":"y"}]}]}`,
		"content object":         `{"messages":[{"role":"user","content":{"text":"x"}}]}`,
		"tool call unknown type": `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"magic","magic":{}}]}]}`,
		"tool call extra field":  `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"n","arguments":"{}","note":"x"}}]}]}`,
		"arguments number":       `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"n","arguments":5}}]}]}`,
		"tool unknown type":      `{"messages":[],"tools":[{"type":"web_search"}]}`,
		"tool extra field":       `{"messages":[],"tools":[{"type":"function","function":{"name":"n","examples":["x"]}}]}`,
		"messages not array":     `{"messages":"hi"}`,
		"stop object":            `{"messages":[],"stop":{"a":"b"}}`,
		"stop entry object":      `{"messages":[],"stop":[{"a":"b"}]}`,
		"thinking extra field":   `{"messages":[],"thinking":{"type":"enabled","notes":"x"}}`,
		"thinking nested object": `{"messages":[],"thinking":{"type":{"a":"b"}}}`,
		"stream_options extra":   `{"messages":[],"stream_options":{"include_usage":true,"tag":"x"}}`,
		"logit_bias string":      `{"messages":[],"logit_bias":{"50256":"x"}}`,
		"modality unknown":       `{"messages":[],"modalities":["text","video"]}`,
		"tool_choice extra":      `{"messages":[],"tool_choice":{"type":"function","function":{"name":"n","why":"x"}}}`,
	} {
		if _, err := TokenizeChat([]byte(body), markTransform); err == nil {
			t.Errorf("%s: want the request blocked, got nil error", name)
		}
	}
}

func TestTokenizeChat_ScalarExtrasPass(t *testing.T) {
	in := `{"model":"m","messages":[{"role":"user","content":"x","cache_hint":true}],"tool_stream":true,"do_sample":false,"seed":7,"top_p":null}`
	if _, err := TokenizeChat([]byte(in), markTransform); err != nil {
		t.Fatalf("number, boolean and null extras should pass: %v", err)
	}
}

// Arguments are JSON text. Redacting them must leave valid JSON whose
// decoded values carry the tokens, and restoring must give back the
// client's exact bytes, quotes and backslashes included.
func TestTokenizeChat_ArgumentsRoundTripWithRealEngine(t *testing.T) {
	e := newEngine(t)
	args := `{"command": "type C:\\Users\\jane\\notes.txt", "to": "jane.roe@acmecorp.com"}`
	argsJSON, _ := json.Marshal(args)
	in := `{"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"bash","arguments":` + string(argsJSON) + `}}]}]}`

	out, err := TokenizeChat([]byte(in), e.Tokenize)
	if err != nil {
		t.Fatal(err)
	}
	sent := gjson.GetBytes(out, "messages.0.tool_calls.0.function.arguments").String()
	if strings.Contains(sent, "acmecorp") {
		t.Fatalf("email reached the provider: %s", sent)
	}
	var decoded map[string]string
	if err := json.Unmarshal([]byte(sent), &decoded); err != nil {
		t.Fatalf("redacted arguments are not valid JSON: %v\n%s", err, sent)
	}
	if !strings.HasPrefix(decoded["command"], `type C:\Users\`) {
		t.Errorf("command damaged: %q", decoded["command"])
	}
	if back := DetokenizeJSONText(sent, e.Detokenize); back != args {
		t.Errorf("round trip changed the arguments:\n got %s\nwant %s", back, args)
	}
}

// Prompt caching: a resent conversation must redact to identical bytes,
// including a tool call the model wrote with tokens that the client got
// back restored and is now sending again.
func TestTokenizeChat_StableAcrossTurns(t *testing.T) {
	e := newEngine(t)
	in := []byte(`{"messages":[{"role":"system","content":"repo of jane.roe@acmecorp.com"},{"role":"user","content":"mail jane.roe@acmecorp.com"}]}`)
	first, err := TokenizeChat(in, e.Tokenize)
	if err != nil {
		t.Fatal(err)
	}
	second, err := TokenizeChat(in, e.Tokenize)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("same request redacted two ways:\n%s\n%s", first, second)
	}

	// The model replies using the token; the client gets the real value.
	tok := gjson.GetBytes(first, "messages.1.content").String()[len("mail "):]
	modelArgs := `{"to":"` + tok + `"}`
	clientArgs := DetokenizeJSONText(modelArgs, e.Detokenize)
	if clientArgs != `{"to":"jane.roe@acmecorp.com"}` {
		t.Fatalf("restore gave %s", clientArgs)
	}
	argsJSON, _ := json.Marshal(clientArgs)
	next := `{"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"mail","arguments":` + string(argsJSON) + `}}]}]}`
	out, err := TokenizeChat([]byte(next), e.Tokenize)
	if err != nil {
		t.Fatal(err)
	}
	if got := gjson.GetBytes(out, "messages.0.tool_calls.0.function.arguments").String(); got != modelArgs {
		t.Errorf("resent arguments = %s, want what the model wrote, %s", got, modelArgs)
	}
}

func TestTokenizeChat_ArgumentsThatAreNotJSONAreStillScanned(t *testing.T) {
	in := `{"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"n","arguments":"{\"a\": \"cut off"}}]}]}`
	out, err := TokenizeChat([]byte(in), markTransform)
	if err != nil {
		t.Fatal(err)
	}
	if got := gjson.GetBytes(out, "messages.0.tool_calls.0.function.arguments").String(); got != `TOK:{"a": "cut off` {
		t.Errorf("arguments = %q", got)
	}
}

func TestTokenizeChat_ArgumentsKeepWhitespaceWhenUnchanged(t *testing.T) {
	in := `{"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"n","arguments":"  {\"a\": 1}\n"}}]}]}`
	out, err := TokenizeChat([]byte(in), func(s string) (string, error) { return s, nil })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, []byte(in)) {
		t.Errorf("an unchanged body was rewritten:\n%s", out)
	}
}

func TestDetokenizeChatResponse(t *testing.T) {
	restore := func(s string) string { return strings.ReplaceAll(s, "TOKEN", "real") }
	in := `{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"see TOKEN","reasoning_content":"TOKEN again",` +
		`"tool_calls":[{"id":"c","type":"function","function":{"name":"TOKEN","arguments":"{\"p\":\"TOKEN\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":5}}`
	r := gjson.ParseBytes(DetokenizeChatResponse([]byte(in), restore))
	for path, want := range map[string]string{
		"choices.0.message.content":                         "see real",
		"choices.0.message.reasoning_content":               "real again",
		"choices.0.message.tool_calls.0.function.arguments": `{"p":"real"}`,
		"choices.0.message.tool_calls.0.function.name":      "TOKEN",
		"id": "x",
	} {
		if got := r.Get(path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if bad := []byte(`{"choices":[`); !bytes.Equal(DetokenizeChatResponse(bad, restore), bad) {
		t.Error("invalid JSON should come back unchanged")
	}
}

// spliceJSONText must line its offsets up on nested values, so the
// fallback that drops the model's spacing is never what actually runs.
func TestSpliceJSONText_NestedKeepsSpacing(t *testing.T) {
	doc := `{ "hosts": { "a.com": [ "x", 1, { "k": "y" } ] },  "n": null }`
	out, ok, err := spliceJSONText(doc, gjson.Parse(doc), markTransform)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	want := `{ "TOK:hosts": { "TOK:a.com": [ "TOK:x", 1, { "TOK:k": "TOK:y" } ] },  "TOK:n": null }`
	if out != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
}

// Fields OpenCode's Chat Completions client sends in normal use: an end-user
// label, a structured-output schema, a PDF attachment, and Gemini's thought
// signature on a tool call.
func TestTokenizeChat_OpenCodeExtras(t *testing.T) {
	in := `{"user":"jane@acme.com","response_format":{"type":"json_schema","json_schema":{"name":"r","schema":{"type":"object"},"strict":true}},` +
		`"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"acme-report.pdf","file_data":"data:application/pdf;base64,AAAA"}}]},` +
		`{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"n","arguments":"{}"},"extra_content":{"google":{"thought_signature":"sig"}}}]}]}`
	out, err := TokenizeChat([]byte(in), markTransform)
	if err != nil {
		t.Fatal(err)
	}
	r := gjson.ParseBytes(out)
	for path, want := range map[string]string{
		"user":                                "TOK:jane@acme.com",
		"messages.0.content.0.file.filename":  "TOK:acme-report.pdf",
		"messages.0.content.0.file.file_data": "data:application/pdf;base64,AAAA",
		"messages.1.tool_calls.0.extra_content.google.thought_signature": "sig",
		"response_format.json_schema.name":                               "r",
	} {
		if got := r.Get(path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

// Tool definitions: description and schema free text are scanned; names
// and schema structure are not.
func TestTokenizeChat_ToolDefinitionsScanned(t *testing.T) {
	in := `{"messages":[],"stop":["END","STOP"],"thinking":{"type":"enabled","clear_thinking":false},"tool_choice":{"type":"function","function":{"name":"q"}},` +
		`"tools":[{"type":"function","function":{"name":"q","description":"Query db01.acme.com",` +
		`"parameters":{"type":"object","properties":{"host":{"type":"string","description":"host name","enum":["db01"]}},"required":["host"]}}}]}`
	out, err := TokenizeChat([]byte(in), markTransform)
	if err != nil {
		t.Fatal(err)
	}
	r := gjson.ParseBytes(out)
	for path, want := range map[string]string{
		"tools.0.function.description":                            "TOK:Query db01.acme.com",
		"tools.0.function.parameters.properties.host.description": "TOK:host name",
		"tools.0.function.parameters.properties.host.enum.0":      "TOK:db01",
		"tools.0.function.parameters.properties.host.type":        "string",
		"tools.0.function.parameters.required.0":                  "host",
		"tools.0.function.name":                                   "q",
		"tool_choice.function.name":                               "q",
		"stop.0":                                                  "TOK:END",
		"stop.1":                                                  "TOK:STOP",
	} {
		if got := r.Get(path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}
