package rules

import "testing"

// The label company says the same about every name, so it gives none away,
// unless the entry is that word. Any other word of the value is refused.
func TestCheckLabel_Company(t *testing.T) {
	for _, c := range []struct {
		label string
		e     Entry
		ok    bool
	}{
		{"company", Entry{Value: "Boring Company Ltd"}, true},
		{"company", Entry{Value: "BoringCompany"}, true},
		{"company", Entry{Value: `Boring\s?Company`, Regex: true}, true},
		{"company", Entry{Value: "Company"}, false},
		{"company", Entry{Value: "Com-pany"}, false},
		{"company", Entry{Value: `comp\w+`, Regex: true}, false},
		{"boring", Entry{Value: "Boring Company Ltd"}, false},
		{"maria", Entry{Value: "Maria Quill"}, false},
	} {
		if err := CheckLabel(c.label, c.e); (err == nil) != c.ok {
			t.Errorf("%s for %q: %v", c.label, c.e.Value, err)
		}
		if err := (&Config{Block: []Entry{{Value: c.e.Value, Regex: c.e.Regex, Label: c.label}}}).Validate(); (err == nil) != c.ok {
			t.Errorf("rules.json with %s for %q: %v", c.label, c.e.Value, err)
		}
	}
}
