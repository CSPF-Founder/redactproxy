package redact

import "testing"

func TestCompactUSPhone(t *testing.T) {
	gone := []string{"4152670137"}
	runLeakCases(t, []leakCase{
		{"text", "call +14152670137 now", gone, []string{"call ", " now"}},
		{"tel link", "tel:+14152670137", gone, []string{"tel:"}},
		{"json", `{"phone":"+14152670137"}`, gone, nil},
		{"end of sentence", "It is +14152670137.", gone, nil},
		{"fictional range", "+14155550137", []string{"4155550137"}, nil},
		{"url escaped", "to=%2B14152670137&x=1", gone, []string{"&x=1"}},
	})
	runLeakCases(t, same("+141526701375", "+1698765432100", "+11234567890", "+14151670137", "x+14152670137", "14152670137"))
}
