package jsonwalk

import (
	"regexp"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// FieldTransform is a transform that also gets the name a value stands
// under; see Options.Field.
type FieldTransform func(name, value string) (string, error)

// secretNameRe picks the names worth asking a FieldTransform about; the
// rest of a tool call's arguments is not scanned twice.
var secretNameRe = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|cred|auth|sess|cookie|sid`)

// tokenizeNamed applies field to each string in doc, JSON text, that
// stands under a name like a secret's, and returns doc with the changed
// ones spliced in. Text that is not a JSON object or array is returned as
// it is: the ordinary scan sees names and values together there.
func tokenizeNamed(doc string, field FieldTransform) (string, error) {
	if !secretNameRe.MatchString(doc) || !gjson.Valid(doc) {
		return doc, nil
	}
	type edit struct {
		start, end int
		val        string
	}
	var edits []edit
	var err error
	var walk func(name string, v gjson.Result) bool
	walk = func(name string, v gjson.Result) bool {
		if v.IsObject() || v.IsArray() {
			v.ForEach(func(k, child gjson.Result) bool {
				n := name
				if v.IsObject() {
					n = k.String()
				}
				return walk(n, child)
			})
			return err == nil
		}
		if v.Type != gjson.String || !secretNameRe.MatchString(name) {
			return true
		}
		orig := v.String()
		var nv string
		if nv, err = field(name, orig); err != nil || nv == orig {
			return err == nil
		}
		if v.Index <= 0 || !strings.HasPrefix(doc[min(v.Index, len(doc)):], v.Raw) {
			err = shapeErrorf("a tool call argument could not be located for redaction")
			return false
		}
		var enc []byte
		if enc, err = jsonEncodeString(nv); err != nil {
			return false
		}
		edits = append(edits, edit{v.Index, v.Index + len(v.Raw), string(enc)})
		return true
	}
	if walk("", gjson.Parse(doc)); err != nil {
		return "", err
	}
	if len(edits) == 0 {
		return doc, nil
	}
	var b strings.Builder
	last := 0
	for _, e := range edits {
		b.WriteString(doc[last:e.start])
		b.WriteString(e.val)
		last = e.end
	}
	b.WriteString(doc[last:])
	return b.String(), nil
}

// tokenizeNamedObjects runs tokenizeNamed on the objects at paths in raw.
func tokenizeNamedObjects(raw []byte, paths []string, field FieldTransform) ([]byte, error) {
	if len(paths) == 0 {
		return raw, nil
	}
	type edit struct {
		at       int
		old, val string
	}
	var edits []edit
	get := newSubtreeGetter(raw, gjson.ParseBytes(raw))
	for _, p := range paths {
		v := get(p)
		val, err := tokenizeNamed(v.Raw, field)
		if err != nil {
			return nil, err
		}
		if val == v.Raw {
			continue
		}
		if !matchesAt(raw, v.Index, v.Raw) {
			return nil, shapeErrorf("a tool call's input could not be located for redaction")
		}
		edits = append(edits, edit{v.Index, v.Raw, val})
	}
	if len(edits) == 0 {
		return raw, nil
	}
	slices.SortFunc(edits, func(a, b edit) int { return a.at - b.at })
	out := make([]byte, 0, len(raw)+64*len(edits))
	last := 0
	for _, e := range edits {
		out = append(append(out, raw[last:e.at]...), e.val...)
		last = e.at + len(e.old)
	}
	return append(out, raw[last:]...), nil
}
