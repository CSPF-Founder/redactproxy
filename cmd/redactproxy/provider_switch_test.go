package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// switchCase sets a folder up for one provider and switches it.
type folder struct {
	t         *testing.T
	dir, data string
}

func newFolder(t *testing.T) folder { return folder{t, t.TempDir(), t.TempDir()} }

func (f folder) wizard(answers string) string {
	f.t.Helper()
	out, err := wizardIn(f.t, f.dir, answers, "--engagement", "e", "--data-dir", f.data)
	if err != nil {
		f.t.Fatalf("%v\n%s", err, out)
	}
	return out
}

func (f folder) upstream() string {
	data, _ := os.ReadFile(filepath.Join(f.data, "engagements", "e", "upstream.txt"))
	return strings.TrimSpace(string(data))
}

func (f folder) file(name string) string {
	data, _ := os.ReadFile(filepath.Join(f.dir, name))
	return string(data)
}

const claudeSettings = ".claude/settings.local.json"

// The answers up to the provider question: no names or domains, the agent,
// then the media and base64 questions left at their defaults.
func upTo(agent string) string {
	media := "\n\n"
	if agent != "1" {
		media += "\n\n"
	}
	return "\n\n" + agent + "\n" + media + "\n"
}

const yes = "y\ny\ny\ny\ny\ny\ny\ny\n"

func TestSwitch_OtherAgentStillOnTheOldProvider(t *testing.T) {
	f := newFolder(t)
	f.wizard(upTo("1") + "1\n" + yes)
	if !strings.Contains(f.file(claudeSettings), "ANTHROPIC_BASE_URL") {
		t.Fatal("Claude Code was not set up")
	}
	before := f.file(claudeSettings)
	out := f.wizard(upTo("2") + "2\n1\n1\nkey-1\n" + yes)
	if f.upstream() != "" || f.file("opencode.json") != "" || f.file(claudeSettings) != before {
		t.Errorf("switched to %q; opencode.json: %s", f.upstream(), f.file("opencode.json"))
	}
	if !strings.Contains(out, "NOT switched") || !strings.Contains(out, "Claude Code") || !strings.Contains(out, "3) Both") {
		t.Errorf("not said:\n%s", out)
	}
	// Both at once does it.
	out = f.wizard(upTo("3") + "2\n1\n1\nkey-1\n" + yes)
	if f.upstream() != zaiUpstreamURL || !strings.Contains(f.file(claudeSettings), zaiAnthropicPath) || !strings.Contains(f.file("opencode.json"), openCodeZAICodingProvider) {
		t.Errorf("not switched: %q\n%s", f.upstream(), out)
	}
	// The same the other way round: OpenCode is on z.ai now.
	out = f.wizard(upTo("1") + "1\n" + yes)
	if f.upstream() != zaiUpstreamURL || !strings.Contains(out, "NOT switched") || !strings.Contains(out, "OpenCode") {
		t.Errorf("switched to %q under OpenCode:\n%s", f.upstream(), out)
	}
	// Nothing to say when nothing changes.
	if out = f.wizard(upTo("2") + "2\n1\n1\n\n" + yes); strings.Contains(out, "NOT switched") {
		t.Errorf("the same provider again:\n%s", out)
	}
}

func TestSwitch_OpenCodeByHand(t *testing.T) {
	const manual = "https://llm.acmebank.com"
	f := newFolder(t)
	f.wizard(upTo("2") + "2\n1\n1\nkey-1\n" + yes)
	out := f.wizard(upTo("2") + "3\n" + manual + "\n" + yes)
	if f.upstream() != zaiUpstreamURL || !strings.Contains(out, "run `redactproxy wizard` again") {
		t.Errorf("upstream %q:\n%s", f.upstream(), out)
	}
	// The values are in now.
	write(t, filepath.Join(f.dir, "opencode.json"), `{"provider":{"acme":{"options":{"baseURL":"http://127.0.0.1:8787/v1"}}},"model":"acme/x"}`)
	f.wizard(upTo("2") + "3\n" + manual + "\n" + yes)
	if f.upstream() != manual {
		t.Errorf("never finishes: upstream %q", f.upstream())
	}

	// A commented file is the user's to edit.
	f = newFolder(t)
	write(t, filepath.Join(f.dir, "opencode.jsonc"), `{ // mine
		"provider":{"anthropic":{"options":{"baseURL":"http://127.0.0.1:8787/v1"}}}}`)
	out = f.wizard(upTo("2") + "2\n1\n1\nkey-1\n" + yes)
	if f.upstream() != "" || !strings.Contains(out, "opencode.jsonc") || strings.Contains(out, "opencode.json still") || strings.Contains(out, "opencode.json is") {
		t.Errorf("upstream %q:\n%s", f.upstream(), out)
	}
	write(t, filepath.Join(f.dir, "opencode.jsonc"), `{ // mine
		"provider":{"zai-coding-plan":{"options":{"baseURL":"http://127.0.0.1:8787/api/coding/paas/v4"}}}}`)
	f.wizard(upTo("2") + "2\n1\n1\nkey-1\n" + yes)
	if f.upstream() != zaiUpstreamURL {
		t.Errorf("never finishes: upstream %q", f.upstream())
	}
}
