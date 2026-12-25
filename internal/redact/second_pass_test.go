package redact

import "testing"

// What a text gives at first is what it gives once all its values are known.
func TestTokenize_FirstCallIsFinal(t *testing.T) {
	texts := compareTexts()
	step := 3
	if raceDetectorEnabled {
		step = 60
	}
	for i := 0; i < len(texts); i += step {
		e, _ := newTestEngine(t)
		first, err := e.Tokenize(texts[i])
		if err != nil {
			t.Fatal(err)
		}
		e.SetDetectors(DefaultDetectors()) // forgets what was cached
		if again, _ := e.Tokenize(texts[i]); again != first {
			t.Errorf("%q was sent as %q, and then as %q", texts[i], first, again)
		}
	}
	for _, text := range []string{"password=Harbor!Lamp42 then Harbor!Lamp42", "password=Harbor!Lamp42", "[+] ACMEBANK\\jdoe:Harbor!Lamp42 and jdoe of ACMEBANK", "pwd='ab12cd' password='ab12cd99' ab12cd99 ab12cd"} {
		e, _ := newTestEngine(t)
		first := hidden(t, e, text)
		e.SetDetectors(DefaultDetectors())
		if again := hidden(t, e, text); again != first {
			t.Errorf("%q was sent as %q, and then as %q", text, first, again)
		}
	}
}
