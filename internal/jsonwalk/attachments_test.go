package jsonwalk

import (
	"errors"
	"testing"

	"github.com/tidwall/gjson"
)

// Everything readable in a document is redacted: title, context, a
// plain-text source and a content source's text. Binary data is not.
func TestTokenize_DocumentTextRedacted(t *testing.T) {
	in := `{"messages":[{"role":"user","content":[` +
		`{"type":"document","title":"Acme audit","context":"for Acme","source":{"type":"text","media_type":"text/plain","data":"host db01.acme.com"}},` +
		`{"type":"document","source":{"type":"content","content":[{"type":"text","text":"part one"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}},` +
		`{"type":"document","title":"scan.pdf","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}},` +
		`{"type":"tool_result","tool_use_id":"t","content":[{"type":"document","source":{"type":"content","content":"nested text"}}]}` +
		`]}]}`
	out, err := Tokenize([]byte(in), markTransform)
	if err != nil {
		t.Fatal(err)
	}
	r := gjson.ParseBytes(out)
	for path, want := range map[string]string{
		"messages.0.content.0.title":                        "TOK:Acme audit",
		"messages.0.content.0.context":                      "TOK:for Acme",
		"messages.0.content.0.source.data":                  "TOK:host db01.acme.com",
		"messages.0.content.0.source.media_type":            "text/plain",
		"messages.0.content.1.source.content.0.text":        "TOK:part one",
		"messages.0.content.1.source.content.1.source.data": "AAAA",
		"messages.0.content.2.title":                        "TOK:scan.pdf",
		"messages.0.content.2.source.data":                  "JVBERi0=",
		"messages.0.content.3.content.0.source.content":     "TOK:nested text",
	} {
		if got := r.Get(path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}

func TestTokenize_DocumentUnknownShapeBlocks(t *testing.T) {
	for name, doc := range map[string]string{
		"extra field":        `{"type":"document","source":{"type":"text","data":"x"},"summary":"y"}`,
		"unknown source":     `{"type":"document","source":{"type":"magic","data":"x"}}`,
		"source extra field": `{"type":"document","source":{"type":"url","url":"https://x","note":"y"}}`,
		"content block type": `{"type":"document","source":{"type":"content","content":[{"type":"audio"}]}}`,
	} {
		if _, err := Tokenize([]byte(`{"messages":[{"role":"user","content":[`+doc+`]}]}`), markTransform); err == nil {
			t.Errorf("%s: want blocked", name)
		}
	}
}

// BlockAttachments stops requests carrying data the proxy cannot read,
// on both walkers, wherever it sits, and only those.
func TestTokenizeWith_BlockAttachments(t *testing.T) {
	block := Options{BlockAttachments: true}
	blocked := map[string]string{
		"pdf":            `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"x"}}]}]}`,
		"url":            `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`,
		"in tool result": `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"document","source":{"type":"file","file_id":"f"}}]}]}]}`,
		"in a batch":     `{"requests":[{"custom_id":"a","params":{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"x"}}]}]}}]}`,
	}
	for name, body := range blocked {
		if _, err := TokenizeWith([]byte(body), markTransform, block); !errors.Is(err, ErrAttachmentBlocked) {
			t.Errorf("%s: err = %v, want ErrAttachmentBlocked", name, err)
		}
		if _, err := TokenizeWith([]byte(body), markTransform, Options{}); err != nil {
			t.Errorf("%s: allowed by default, got %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"text document": `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"x"}}]}]}`,
		"image":         `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"x"}}]}]}`,
	} {
		if _, err := TokenizeWith([]byte(body), markTransform, block); err != nil {
			t.Errorf("%s: should not count as an attachment: %v", name, err)
		}
	}

	chatPDF := `{"messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,x"}}]}]}`
	if _, err := TokenizeChatWith([]byte(chatPDF), markTransform, block); !errors.Is(err, ErrAttachmentBlocked) {
		t.Errorf("chat file part: err = %v, want ErrAttachmentBlocked", err)
	}
	if _, err := TokenizeChatWith([]byte(chatPDF), markTransform, Options{}); err != nil {
		t.Errorf("chat file part allowed by default, got %v", err)
	}
	chatImage := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,x"}}]}]}`
	if _, err := TokenizeChatWith([]byte(chatImage), markTransform, block); err != nil {
		t.Errorf("chat image should not count as an attachment: %v", err)
	}
}

func TestTokenizeWith_BlockImages(t *testing.T) {
	block := Options{BlockImages: true}
	msgs := map[string]string{
		"image":          `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"x"}}]}]}`,
		"in tool result": `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"x"}}]}]}]}`,
		"in document":    `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"x"}}]}}]}]}`,
	}
	for name, body := range msgs {
		if _, err := TokenizeWith([]byte(body), markTransform, block); !errors.Is(err, ErrImageBlocked) {
			t.Errorf("%s: err = %v, want ErrImageBlocked", name, err)
		}
		if _, err := TokenizeWith([]byte(body), markTransform, Options{BlockAttachments: true}); err != nil {
			t.Errorf("%s: blocking attachments alone should not block an image: %v", name, err)
		}
	}
	pdf := `{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"x"}}]}]}`
	if _, err := TokenizeWith([]byte(pdf), markTransform, block); err != nil {
		t.Errorf("blocking images alone should not block a PDF: %v", err)
	}
	chatImage := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,x"}}]}]}`
	if _, err := TokenizeChatWith([]byte(chatImage), markTransform, block); !errors.Is(err, ErrImageBlocked) {
		t.Errorf("chat image: err = %v, want ErrImageBlocked", err)
	}
}

// Every media part type the Chat walker accepts is stopped by its own
// setting, and only by it. Found in review: video_url and input_audio went
// out with images and attachments both blocked.
func TestTokenizeChatWith_EachMediaTypeHasItsOwnBlock(t *testing.T) {
	id := func(s string) (string, error) { return s, nil }
	parts := map[string]struct {
		part string
		opts Options
		err  error
	}{
		"image_url":   {`{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}`, Options{BlockImages: true}, ErrImageBlocked},
		"video_url":   {`{"type":"video_url","video_url":{"url":"data:video/mp4;base64,AAAA"}}`, Options{BlockVideo: true}, ErrVideoBlocked},
		"input_audio": {`{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}`, Options{BlockAudio: true}, ErrAudioBlocked},
		"file":        {`{"type":"file","file":{"file_data":"data:application/pdf;base64,AAAA"}}`, Options{BlockAttachments: true}, ErrAttachmentBlocked},
	}
	for typ, c := range parts {
		body := []byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"hi"},` + c.part + `]}]}`)
		if _, err := TokenizeChatWith(body, id, c.opts); !errors.Is(err, c.err) {
			t.Errorf("%s with its own block: err = %v, want %v", typ, err, c.err)
		}
		for other, o := range parts {
			if other == typ {
				continue
			}
			if _, err := TokenizeChatWith(body, id, o.opts); err != nil {
				t.Errorf("%s blocked by the %s setting: %v", typ, other, err)
			}
		}
	}
}
