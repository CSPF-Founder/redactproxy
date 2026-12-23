package redact

import (
	"strings"
	"testing"
)

type leakCase struct {
	name, in string
	gone     []string
	kept     []string
}

func runLeakCases(t *testing.T, cases []leakCase) {
	t.Helper()
	for _, c := range cases {
		e, _ := newTestEngine(t)
		out, err := e.Tokenize(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, g := range c.gone {
			if strings.Contains(out, g) {
				t.Errorf("%s: %q still in %q", c.name, g, out)
			}
		}
		for _, k := range c.kept {
			if !strings.Contains(out, k) {
				t.Errorf("%s: %q missing from %q", c.name, k, out)
			}
		}
		if back := e.Detokenize(out); back != c.in {
			t.Errorf("%s: restored\n     %q\nwant %q", c.name, back, c.in)
		}
		if again, err := e.Tokenize(out); err != nil || again != out {
			t.Errorf("%s: tokenized again\n     %q\nwant %q", c.name, again, out)
		}
	}
}

func same(ins ...string) (out []leakCase) {
	for _, in := range ins {
		out = append(out, leakCase{name: in, in: in, kept: []string{in}})
	}
	return out
}
