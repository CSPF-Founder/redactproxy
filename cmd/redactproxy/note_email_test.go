package main

import (
	"strings"
	"testing"
)

// The proxy restores the name of an address on its own, so the note must not
// tell the agent to avoid it.
func TestNote_EmailNameAlone(t *testing.T) {
	if strings.Contains(claudeMemorySnippet, "part alone") || !strings.Contains(claudeMemorySnippet, "`user-<hex>` alone is the name before the `@`") {
		t.Errorf("the note says:\n%s", claudeMemorySnippet)
	}
}
