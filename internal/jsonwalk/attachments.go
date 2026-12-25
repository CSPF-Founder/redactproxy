package jsonwalk

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// This file covers attachments and images: documents and images in a
// Messages request, file and image parts in a Chat Completions one.
// Everything readable in them is redacted like any other text. What is not
// readable, a PDF's or an image's own data, cannot be, and Options decides
// whether a request carrying such data goes out at all.

// Options adjusts what a Tokenize call lets through.
type Options struct {
	// Field, if set, is asked first about each string in a tool call's
	// arguments that stands under a name like a secret's ("password",
	// "api_key"): there the name, which the value alone does not carry, is
	// what tells a password. A value it returns unchanged is scanned like
	// any other.
	Field FieldTransform
	// BlockAttachments blocks any request carrying file data the proxy
	// cannot read, and so cannot redact: a document whose source is
	// base64, a URL or an uploaded file id, or a Chat Completions file
	// part. Text in or around an attachment is redacted either way.
	BlockAttachments bool
	// BlockImages blocks any request carrying an image: a Messages image
	// block (also inside a tool result or a document), or a Chat
	// Completions image_url part. A screenshot or a pasted picture can
	// show client data the proxy cannot redact.
	BlockImages bool
	// BlockVideo blocks any request carrying a video: a Chat Completions
	// video_url part. A video shows client data as an image does.
	BlockVideo bool
	// BlockAudio blocks any request carrying audio: a Chat Completions
	// input_audio part. Recorded speech can name clients and hosts.
	BlockAudio bool
	// LinkHoldsData, if set, is asked about each link to media that is
	// let through. The provider downloads the media from the link, so it
	// cannot be redacted: a link holding client data blocks the request.
	LinkHoldsData func(link string) (bool, error)
	// Reply, if set, returns what the model wrote for a text of one of its
	// replies, if that is known. It is asked only about the assistant's
	// messages, and the answer is scanned like any other text.
	Reply func(text string) (original string, ok bool)
	// Thinking, if set, returns the text to send for a block signed by the
	// provider. Without it such a block goes as it is.
	Thinking func(signature, text string) (string, error)
}

// ErrMediaLink is returned, wrapped, when Options.LinkHoldsData stops a
// request.
var ErrMediaLink = errors.New("request links to media at an address that holds sensitive data")

// ErrAttachmentBlocked is returned, wrapped, when Options.BlockAttachments
// stops a request.
var ErrAttachmentBlocked = errors.New("request carries a file attachment, and this engagement blocks attachments the proxy cannot redact")

// ErrImageBlocked is returned, wrapped, when Options.BlockImages stops a
// request.
var ErrImageBlocked = errors.New("request carries an image, and this engagement blocks images")

// ErrVideoBlocked is returned, wrapped, when Options.BlockVideo stops a
// request.
var ErrVideoBlocked = errors.New("request carries a video, and this engagement blocks video")

// ErrAudioBlocked is returned, wrapped, when Options.BlockAudio stops a
// request.
var ErrAudioBlocked = errors.New("request carries audio, and this engagement blocks audio")

// mediaCheck is one kind of media, how an API shape marks it, and whether
// it is blocked.
type mediaCheck struct {
	block   bool
	matches func(gjson.Result) bool
	err     error
}

// TokenizeWith is Tokenize with opts applied.
func TokenizeWith(raw []byte, tf func(string) (string, error), opts Options) ([]byte, error) {
	// The Messages API has no video or audio blocks.
	if err := checkMedia(raw,
		mediaCheck{opts.BlockAttachments, isOpaqueDocument, ErrAttachmentBlocked},
		mediaCheck{opts.BlockImages, isImageBlock, ErrImageBlocked},
	); err != nil {
		return nil, err
	}
	if !opts.BlockAttachments || !opts.BlockImages {
		if err := checkLinks(raw, messagesLink, opts.LinkHoldsData); err != nil {
			return nil, err
		}
	}
	if err := checkBody(raw); err != nil {
		return nil, err
	}
	raw, err := originals(raw, opts, false)
	if err != nil {
		return nil, err
	}
	return tokenize(raw, tf, opts.Field)
}

// TokenizeChatWith is TokenizeChat with opts applied.
func TokenizeChatWith(raw []byte, tf func(string) (string, error), opts Options) ([]byte, error) {
	// One check per media part type contentPart in chat.go accepts;
	// TestTokenizeChatWith_EachMediaTypeHasItsOwnBlock covers each.
	if err := checkMedia(raw,
		mediaCheck{opts.BlockAttachments, isChatFilePart, ErrAttachmentBlocked},
		mediaCheck{opts.BlockImages, isChatPart("image_url"), ErrImageBlocked},
		mediaCheck{opts.BlockVideo, isChatPart("video_url"), ErrVideoBlocked},
		mediaCheck{opts.BlockAudio, isChatPart("input_audio"), ErrAudioBlocked},
	); err != nil {
		return nil, err
	}
	if !opts.BlockAttachments || !opts.BlockImages || !opts.BlockVideo || !opts.BlockAudio {
		if err := checkLinks(raw, chatLink, opts.LinkHoldsData); err != nil {
			return nil, err
		}
	}
	if err := checkBody(raw); err != nil {
		return nil, err
	}
	raw, err := originals(raw, opts, true)
	if err != nil {
		return nil, err
	}
	return tokenizeChat(raw, tf, opts.Field)
}

// checkMedia returns the error of the first blocked kind of media found
// in raw, in the order given.
func checkMedia(raw []byte, checks ...mediaCheck) error {
	if !slices.ContainsFunc(checks, func(c mediaCheck) bool { return c.block }) || !gjson.ValidBytes(raw) {
		return nil
	}
	root := gjson.ParseBytes(raw)
	for _, c := range checks {
		if !c.block {
			continue
		}
		if where := findAttachment(root, c.matches); where != "" {
			return fmt.Errorf("%w (at %s)", c.err, where)
		}
	}
	return nil
}

// checkLinks asks holdsData about every media link in raw, which linkOf
// takes from a content block, and returns an error for the first that
// holds client data.
func checkLinks(raw []byte, linkOf func(gjson.Result) string, holdsData func(string) (bool, error)) error {
	if holdsData == nil || !gjson.ValidBytes(raw) {
		return nil
	}
	var checkErr error
	where := findAttachment(gjson.ParseBytes(raw), func(v gjson.Result) bool {
		link := linkOf(v)
		if link == "" {
			return false
		}
		holds, err := holdsData(link)
		checkErr = err
		return holds || err != nil
	})
	switch {
	case checkErr != nil:
		return fmt.Errorf("check media link at %s: %w", where, checkErr)
	case where != "":
		return fmt.Errorf("%w (at %s)", ErrMediaLink, where)
	}
	return nil
}

// messagesLink returns the link of a Messages image or document block, or
// "" for any other block or source.
func messagesLink(v gjson.Result) string {
	if t := v.Get("type").String(); t != "image" && t != "document" {
		return ""
	}
	return v.Get("source.url").String()
}

// chatLink returns the link of a Chat Completions media part, or "" if the
// part carries the data itself. Some providers also take a link where
// OpenAI has base64 (input_audio's data, a file's file_data).
func chatLink(v gjson.Result) string {
	typ := v.Get("type").String()
	m := v.Get(typ)
	var link string
	switch typ {
	case "image_url", "video_url":
		link = m.String()
		if m.IsObject() {
			link = m.Get("url").String()
		}
	case "input_audio", "file":
		if link = m.Get("data").String() + m.Get("file_data").String(); !strings.Contains(link, "://") {
			return ""
		}
	}
	link = strings.TrimSpace(link)
	if len(link) >= 5 && strings.EqualFold(link[:5], "data:") {
		return ""
	}
	return link
}

// isImageBlock reports whether v is a Messages image block.
func isImageBlock(v gjson.Result) bool {
	return v.Get("type").String() == "image" && v.Get("source").IsObject()
}

// isChatPart returns a test for a Chat Completions content part of the
// given media type: image_url, video_url or input_audio, each carrying its
// payload in a field named after the type.
func isChatPart(typ string) func(gjson.Result) bool {
	return func(v gjson.Result) bool {
		return v.Get("type").String() == typ && v.Get(typ).Exists()
	}
}

// findAttachment returns the path of the first object anywhere in v that
// matches accepts, or "" if there is none. It searches the whole body rather
// than only where each walker looks, so a batch entry or a nested tool
// result is covered too; matching inside something that merely looks
// like an attachment only ever blocks more.
func findAttachment(v gjson.Result, matches func(gjson.Result) bool) string {
	var found string
	var walk func(r gjson.Result, path string)
	walk = func(r gjson.Result, path string) {
		if found != "" {
			return
		}
		if r.IsObject() && matches(r) {
			found = path
			return
		}
		if r.IsObject() || r.IsArray() {
			r.ForEach(func(k, child gjson.Result) bool {
				p := k.String()
				if path != "" {
					p = path + "." + p
				}
				walk(child, p)
				return found == ""
			})
		}
	}
	walk(v, "")
	return found
}

// isOpaqueDocument reports whether v is a Messages document block whose
// data the proxy cannot read.
func isOpaqueDocument(v gjson.Result) bool {
	if v.Get("type").String() != "document" {
		return false
	}
	switch v.Get("source.type").String() {
	case "text", "content":
		return false
	}
	return true
}

// isChatFilePart reports whether v is a Chat Completions file part.
func isChatFilePart(v gjson.Result) bool {
	return v.Get("type").String() == "file" && v.Get("file").IsObject()
}

// documentPaths returns the paths to redact in a Messages document block:
// its title and context, and its source when that is text (a plain-text
// source's data, or a content source's string or text blocks). A base64,
// URL or file-id source is the document's binary data, and passes as it
// is (see Options.BlockAttachments). Any field or source type it does not
// know is reported as a problem, which blocks the request.
func documentPaths(doc gjson.Result, base string) (paths []string, problem string) {
	if p := shapeProblem(doc, "type", "source", "title", "context", "citations", "cache_control"); p != "" {
		return nil, p
	}
	for _, f := range []string{"title", "context"} {
		switch v := doc.Get(f); {
		case v.Type == gjson.String:
			paths = append(paths, base+"."+f)
		case v.Exists() && v.Type != gjson.Null:
			return nil, f + " not a string"
		}
	}
	if c := doc.Get("citations"); c.Exists() {
		if p := shapeProblem(c, "enabled"); p != "" {
			return nil, "citations " + p
		}
	}
	src := doc.Get("source")
	switch t := src.Get("type").String(); t {
	case "base64":
		if p := shapeProblem(src, "type", "media_type", "data"); p != "" {
			return nil, "source " + p
		}
	case "url":
		if p := shapeProblem(src, "type", "url"); p != "" {
			return nil, "source " + p
		}
	case "file":
		if p := shapeProblem(src, "type", "file_id"); p != "" {
			return nil, "source " + p
		}
	case "text":
		if p := shapeProblem(src, "type", "media_type", "data"); p != "" {
			return nil, "source " + p
		}
		if src.Get("data").Type != gjson.String {
			return nil, "text source data not a string"
		}
		paths = append(paths, base+".source.data")
	case "content":
		if p := shapeProblem(src, "type", "content"); p != "" {
			return nil, "source " + p
		}
		switch content := src.Get("content"); {
		case content.Type == gjson.String:
			paths = append(paths, base+".source.content")
		case content.IsArray():
			content.ForEach(func(i, block gjson.Result) bool {
				switch block.Get("type").String() {
				case "text":
					if p := shapeProblem(block, "type", "text", "cache_control", "citations"); p != "" {
						problem = "source content block " + p
					} else {
						paths = append(paths, fmt.Sprintf("%s.source.content.%d.text", base, i.Int()))
					}
				case "image":
				default:
					problem = fmt.Sprintf("source content block of unrecognized type %q", block.Get("type").String())
				}
				return problem == ""
			})
			if problem != "" {
				return nil, problem
			}
		default:
			return nil, "content source content neither a string nor an array"
		}
	default:
		return nil, fmt.Sprintf("source of unrecognized type %q", t)
	}
	return paths, ""
}
