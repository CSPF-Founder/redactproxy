package jsonwalk

import (
	"errors"
	"fmt"

	"github.com/tidwall/gjson"
)

// This file covers attachments and images: documents and images in a
// Messages request, file and image parts in a Chat Completions one.
// Everything readable in them is redacted like any other text. What is not
// readable, a PDF's or an image's own data, cannot be, and Options decides
// whether a request carrying such data goes out at all.

// Options adjusts what a Tokenize call lets through.
type Options struct {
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
}

// ErrAttachmentBlocked is returned, wrapped, when Options.BlockAttachments
// stops a request.
var ErrAttachmentBlocked = errors.New("request carries a file attachment, and this engagement blocks attachments the proxy cannot redact")

// ErrImageBlocked is returned, wrapped, when Options.BlockImages stops a
// request.
var ErrImageBlocked = errors.New("request carries an image, and this engagement blocks images")

// TokenizeWith is Tokenize with opts applied.
func TokenizeWith(raw []byte, tf func(string) (string, error), opts Options) ([]byte, error) {
	if err := checkMedia(raw, opts, isOpaqueDocument, isImageBlock); err != nil {
		return nil, err
	}
	return Tokenize(raw, tf)
}

// TokenizeChatWith is TokenizeChat with opts applied.
func TokenizeChatWith(raw []byte, tf func(string) (string, error), opts Options) ([]byte, error) {
	if err := checkMedia(raw, opts, isChatFilePart, isChatImagePart); err != nil {
		return nil, err
	}
	return TokenizeChat(raw, tf)
}

// checkMedia applies opts' blocks to raw, given how this API shape marks
// an attachment and an image.
func checkMedia(raw []byte, opts Options, isAttachment, isImage func(gjson.Result) bool) error {
	if (!opts.BlockAttachments && !opts.BlockImages) || !gjson.ValidBytes(raw) {
		return nil
	}
	root := gjson.ParseBytes(raw)
	if opts.BlockAttachments {
		if where := findAttachment(root, isAttachment); where != "" {
			return fmt.Errorf("%w (at %s)", ErrAttachmentBlocked, where)
		}
	}
	if opts.BlockImages {
		if where := findAttachment(root, isImage); where != "" {
			return fmt.Errorf("%w (at %s)", ErrImageBlocked, where)
		}
	}
	return nil
}

// isImageBlock reports whether v is a Messages image block.
func isImageBlock(v gjson.Result) bool {
	return v.Get("type").String() == "image" && v.Get("source").IsObject()
}

// isChatImagePart reports whether v is a Chat Completions image part.
func isChatImagePart(v gjson.Result) bool {
	return v.Get("type").String() == "image_url" && v.Get("image_url").Exists()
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
