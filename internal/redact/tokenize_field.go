package redact

import "strings"

// TokenizeField is Tokenize for a value that stands alone under a name,
// such as a JSON field of a tool call's arguments. A password has no shape
// of its own, so {"password": "Winter2024x"} is only recognized with its
// name in view, and the value is scanned here without it. The pair is
// therefore scanned as text too; if that shows the whole value to be a
// secret, the result is its placeholder. Anything else is Tokenize's.
func (e *Engine) TokenizeField(name, value string) (string, error) {
	if token, err := e.tokenizeNamedSecret(name, value); err != nil || token != "" {
		return token, err
	}
	return e.Tokenize(value)
}

// maxNamedSecretLen bounds what is scanned with its name: longer values
// are documents, not secrets.
const maxNamedSecretLen = 4096

func (e *Engine) tokenizeNamedSecret(name, value string) (string, error) {
	if len(value) < 4 || len(value) > maxNamedSecretLen || strings.ContainsAny(value, "\r\n") || strings.HasSuffix(value, `\`) {
		return "", nil
	}
	// A quote the value does not hold, so that it needs no escaping and is
	// stored as it is.
	i := strings.IndexFunc("\"'`", func(q rune) bool { return !strings.ContainsRune(value, q) })
	if i < 0 {
		return "", nil
	}
	q := "\"'`"[i : i+1]
	before := `"` + name + `": ` + q
	out, err := e.Tokenize(before + value + q)
	if err != nil {
		return "", err
	}
	token, ok := strings.CutPrefix(out, before)
	if !ok {
		return "", nil
	}
	token, ok = strings.CutSuffix(token, q)
	if !ok || token == value {
		return "", nil
	}
	if real, ok := e.store.LookupReal(token); !ok || real != value {
		return "", nil // only part of it, or a host or address: no secret
	}
	return token, nil
}
