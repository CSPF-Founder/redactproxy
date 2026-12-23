package redact

import "testing"

// Passages from OpenCode 2.0.29's own system prompts and tool texts. The
// proxy refuses a Messages request whose system prompt holds client data,
// so a false match here stops OpenCode altogether.
func TestOpenCodePromptHoldsNothing(t *testing.T) {
	e, _ := newTestEngine(t)
	for _, s := range []string{
		"use the documentation at https://opencode.ai/docs to answer",
		"Read <https://opencode.ai/v2/docs/> documentation as the source of truth for V2.\nDo not use <https://opencode.ai/docs/>, which documents V1",
		"To give feedback, users should report the issue at https://github.com/anomalyco/opencode",
		"The full list of models is at https://models.dev",
		"Do not spawn subagents unless the user or applicable AGENTS.md/skill instructions explicitly ask for subagents",
		"instruction files such as AGENTS.md, and environment details like the session ID.",
		"- existing instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/`, `.cursorrules`)",
		"proactively suggest writing it to AGENTS.md so that you will know to run it next time.",
	} {
		found, err := e.Find(s)
		if err != nil {
			t.Fatal(err)
		}
		if len(found) > 0 {
			t.Errorf("%q: %v", s, found)
		}
	}
	runLeakCases(t, append(same("AGENTS.md/skill", "CLAUDE.md/AGENTS.md", "README.md/"),
		leakCase{"a client on .md", "https://agents.md/x clientbank.md/login", []string{"agents.md", "clientbank"}, nil}))
}
