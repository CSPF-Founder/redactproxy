package redact

import (
	"strings"
	"testing"
)

type panicky struct{ on string }

func (p panicky) Detect(text string) ([]Detection, error) {
	if strings.Contains(text, p.on) {
		var none []Detection
		_ = none[len(text)]
	}
	return nil, nil
}

// A detector that panics fails the one text, not the whole process: the
// detectors run in goroutines of their own.
func TestTokenize_DetectorPanicIsAnError(t *testing.T) {
	for name, on := range map[string]string{"text": "boom", "decoded form alone": "\nboom"} {
		e, _ := newTestEngineWithDetectors(t, append(DefaultDetectors(), panicky{on}))
		in := `jane.roe@acmebank.com said \nboom`
		if out, err := e.Tokenize(in); err == nil || out != "" || strings.Contains(err.Error(), "acmebank") {
			t.Errorf("%s: got %q, error %v", name, out, err)
		}
		if out, err := e.Tokenize("jane.roe@acmebank.com said hello"); err != nil || strings.Contains(out, "acmebank") {
			t.Errorf("%s: the next text gave %q, error %v", name, out, err)
		}
	}
}
