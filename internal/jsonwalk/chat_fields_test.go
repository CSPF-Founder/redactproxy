package jsonwalk

import (
	"errors"
	"strings"
	"testing"
)

func scanMark(s string) (string, error) {
	return strings.ReplaceAll(s, "real-target.example", "TOK"), nil
}

func TestTokenizeChat_FieldsScannedOrRefused(t *testing.T) {
	msg := func(extra string) string {
		return `{"model":"m","messages":[{"role":"assistant","content":"x",` + extra + `}]}`
	}
	top := func(extra string) string { return `{"model":"m","messages":[],` + extra + `}` }
	for name, c := range map[string]struct {
		body    string
		refused bool
	}{
		"reasoning":           {msg(`"reasoning":"real-target.example"`), false},
		"reasoning object":    {msg(`"reasoning":{"a":"real-target.example"}`), true},
		"annotations":         {msg(`"annotations":[{"type":"url_citation","url_citation":{"url":"https://real-target.example","title":"real-target.example"}}]`), false},
		"empty annotations":   {msg(`"annotations":[]`), false},
		"empty unknown":       {msg(`"new_field":[]`), false},
		"unknown with text":   {msg(`"new_field":["real-target.example"]`), true},
		"template switches":   {top(`"chat_template_kwargs":{"enable_thinking":false,"n":[1,null]}`), false},
		"template text":       {top(`"chat_template_kwargs":{"a":"real-target.example"}`), true},
		"cache key":           {top(`"prompt_cache_key":"real-target.example"`), false},
		"cache key object":    {top(`"prompt_cache_key":{"x":"real-target.example"}`), true},
		"tier object":         {top(`"service_tier":{"x":"real-target.example"}`), true},
		"schema comment":      {top(`"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","$comment":"real-target.example","properties":{"a":{"type":"string","markdownDescription":"real-target.example"}}}}}]`), false},
		"image unknown field": {`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:x","note":"real-target.example"}}]}]}`, true},
		"image url object":    {`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":{"x":"real-target.example"}}}]}]}`, true},
		"image":               {`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:x","detail":"low"}}]}]}`, false},
	} {
		out, err := TokenizeChat([]byte(c.body), scanMark)
		var shape *ShapeError
		if errors.As(err, &shape) != c.refused || (err != nil) != c.refused {
			t.Errorf("%s: err = %v, want refused = %v", name, err, c.refused)
		}
		if strings.Contains(string(out), "real-target") {
			t.Errorf("%s: sent %s", name, out)
		}
	}
}

func TestTokenizeChat_SchemaProtocolKept(t *testing.T) {
	const body = `{"messages":[],"tools":[{"type":"function","function":{"name":"f","parameters":{"$schema":"https://real-target.example/s","$ref":"#/real-target.example","properties":{"a":{"type":"string","format":"real-target.example","pattern":"real-target.example"}},"required":["real-target.example"]}}}]}`
	if out, err := TokenizeChat([]byte(body), scanMark); err != nil || string(out) != body {
		t.Errorf("got %s, %v", out, err)
	}
}

func TestDetokenizeChatResponse_ErrorAndSideFields(t *testing.T) {
	in := `{"error":{"message":"bad TOK"},"choices":[{"message":{"content":"TOK","annotations":[{"title":"TOK"}],"reasoning_details":[{"text":"TOK"}]}}]}`
	out := DetokenizeChatResponse([]byte(in), func(s string) string { return strings.ReplaceAll(s, "TOK", "real") })
	if strings.Contains(string(out), "TOK") {
		t.Errorf("got %s", out)
	}
}

// A file with no type around it cannot be told from text, nor scanned.
func TestTokenize_FileDataInOddPlaceRefused(t *testing.T) {
	for _, body := range []string{
		`{"messages":[{"role":"user","content":[{"source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"text","text":"x","more":{"media_type":"application/pdf","data":"JVBERi0="}}]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":{"media_type":"image/png","data":"iVBORw0KGgo="}}]}]}`,
	} {
		var shape *ShapeError
		if out, err := Tokenize([]byte(body), scanMark); !errors.As(err, &shape) {
			t.Errorf("got %s, %v; want a ShapeError", out, err)
		}
	}
}
