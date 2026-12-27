package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// claudeMemorySnippet is the suggested addition to a CLAUDE.md so a
// Claude Code session running through redactproxy understands what it's
// looking at, instead of treating placeholder values as garbage, trying
// to "correct" them, or hesitating to use them in tool calls. Kept
// deliberately short: long enough to inform reasoning, short enough
// that it doesn't get lost/ignored the way a long memory entry would.
//
// The rules come first, numbered, one instruction each with its reason
// in a line, and the shapes list last. An earlier version twice this
// length spread the same rules through long paragraphs; in a side by
// side run of the two (four tasks, two runs each per note) the shorter
// one did no worse on any task, so the length was not buying anything.
//
// The example prefixes below reference the real tokenstore.Token*Prefix
// constants directly (string concatenation, not retyped literals) so
// they're compiler-linked to internal/tokenstore/generator.go's actual
// values, rather than hand-typed literals that could quietly go stale as
// new entity types are added without this snippet being revisited. This
// does NOT auto-discover entirely new entity types added in the future,
// which still need one line added here deliberately (Go has no clean
// way to enumerate "every constant in this package" at compile time),
// but at least what IS shown can never silently go wrong.
const claudeMemorySnippet = `## Redaction proxy active (redactproxy)

A local proxy replaces client-sensitive values with stable placeholders
before your requests reach the API, and restores the real values before
any tool runs and before your reply is shown. You only ever see
placeholders; Bash, Read, Edit and MCP tools act on the real values.

Rules. Check them before every tool call or reply that contains a
placeholder:

1. **Copy placeholders exactly.** Take each one character-for-character
   from where it last appeared; if unsure, re-read it. Never retype from
   memory, shorten, split, or swap in a hand-made stand-in such as
   ` + "`sub.<tld>`" + `. Only an exact, complete placeholder is restored, so
   anything else breaks the command, the edit or the report line.
2. **Treat a placeholder as the real thing.** It is a stable name for
   one real value. A fake IP is still a real target: never discount it
   as test data, and never try to guess or "correct" what is behind it.
3. **Don't comment on placeholders, and never write a partial one.** The
   operator sees real values, so a remark about placeholder ranges or
   shapes means nothing to them. Never write a wildcard or partial
   address (` + "`" + tokenstore.TokenIPNetworkPrefix + "x`" + `, a bare /24): it is not restored. Write complete
   hosts and complete CIDR blocks, exactly as they appear in the source.
4. **An unfamiliar placeholder is not an error.** One in code, a config
   key or a file you re-read is either over-redaction (the proxy can
   misfire on text that only looks like a domain) or working as
   intended. Don't cancel, retry or second-guess a command over it. If a
   result looks wrong, check with Bash or Read: local files are ground
   truth.
5. **Keep encoded data local.** Anything a command prints is sent to
   the API, so don't print base64, hex or other encoded data. Decode
   it in the same command and show only what you need, for example
   ` + "`kubectl get secret x -o json | jq '.data | map_values(@base64d)'`" + `
   or ` + "`base64 -d in.b64 > out.txt`" + `, then Read or grep the result. The
   same goes for files: if one holds long encoded text, decode it with
   Bash instead of reading it raw. If the decoded data is binary, save
   it and inspect it with ` + "`file` or `strings`" + `. Never decode in your
   reply. To send encoded data, encode it inside the command
   (` + "`printf %s ... | base64`" + `), never by hand: base64 you write
   yourself would hold the placeholder, not the real value.
6. **Never try to recover a real value.** No encoding, splitting or
   other transformation to see behind a placeholder. It is a client
   confidentiality boundary. Decoding a replaced base64 placeholder with
   Bash, as in rule 5, is fine: the output is redacted like any other.
   So is comparing two placeholders, as shown below: it prints a number,
   never a value.

Two different placeholders can be the same value in another spelling,
such as capitals. If it matters, for example when you count people, do
not guess: compare them with Bash. The real values are put back on the
user's machine, and you only see how many different ones there are:

` + "```" + `
tr A-Z a-z <<'END' | sort -u | wc -l
<placeholder 1>
<placeholder 2>
END
` + "```" + `

1 means the same value. Keep the quotes around END: a value may hold a
quote itself. For a possible typo, compare how alike they are in the
same way. Print only the result, never the values.

Placeholder shapes:
- Domains: ` + "`" + tokenstore.TokenDomainPrefix + "<16 hex>.<real suffix>`" + `, e.g. ` + "`" + tokenstore.TokenDomainPrefix + "1a2b3c4d5e6f7890.com`" + `
- IPv4: ` + "`" + tokenstore.TokenIPNetworkPrefix + "x.x`" + `, ` + "`" + tokenstore.TokenIPNetworkPrefix2 + "x.x`" + `, ` + "`" + tokenstore.TokenIPNetworkOverflowPrefix + "x.x.x`" + ` (real last octet kept), also inside file names: ` + "`nmap_" + tokenstore.TokenIPNetworkPrefix + "x.x.xml`" + `
- IPv6: ` + "`" + tokenstore.TokenIPv6NetworkPrefix + "...`" + `
- Emails: ` + "`" + tokenstore.TokenEmailLocalPrefix + "<hex>@<domain placeholder>`" + `; ` + "`" + tokenstore.TokenEmailLocalPrefix + "<hex>`" + ` alone is the name before the ` + "`@`" + `
- Phone numbers: ` + "`<area code>-" + tokenstore.TokenPhonePrefix + "xx`, `+<country> 555...`" + `, written like the real number; MAC addresses: ` + "`" + tokenstore.TokenMACPrefix + "...`" + `
- Windows logins: ` + "`" + tokenstore.TokenWinDomainPrefix + `<hex>\` + tokenstore.TokenWinUserPrefix + "<hex>`" + `; card, account and ID numbers: ` + "`0000 ...`, `<country>00 ...`, `000-...`" + `
- Credentials and secrets: ` + "`" + tokenstore.TokenAWSKeyPrefix + "...`, `" + tokenstore.TokenGitHubPrefix + "...`, `" + tokenstore.TokenAWSSecretKeyPrefix + "...`, `" + tokenstore.TokenBearerPrefix + "...`, `" + tokenstore.TokenItsdangerousPrefix + "...`, `" + tokenstore.TokenPasswordHashPrefix + "...`, `" + tokenstore.TokenPasswordPrefix + "...`" + ` and similar
- Values blocked by a rule, and other private text: ` + "`" + tokenstore.TokenCustomBlockPrefix + "<hex>`" + `, or with its kind: ` + "`" + tokenstore.TokenCustomBlockPrefix + "name-<hex>`, `" + tokenstore.TokenCustomBlockPrefix + "host-<hex>`" + `
`

func runMemory(args []string) error {
	fs := flag.NewFlagSet("redactproxy memory", flag.ExitOnError)
	setUsage(fs)
	write := fs.String("write", "", "write the snippet to this file instead of printing it (./CLAUDE.md for Claude Code, ./AGENTS.md for OpenCode and most other agents); appends to an existing file, and leaves a file that already has the note unchanged")
	update := fs.String("update", "", "replace an older note in this file with the current one, leaving the rest of the file as it is; asks first if the note was edited by hand")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *update != "" {
		return updateNoteFile(bufio.NewReader(os.Stdin), *update)
	}
	if *write == "" {
		if _, err := os.Stdout.WriteString(claudeMemorySnippet); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "\n---")
		fmt.Fprintln(os.Stderr, "Suggestion: add this to the engagement folder's own project file: ./CLAUDE.md for")
		fmt.Fprintln(os.Stderr, "Claude Code, ./AGENTS.md for OpenCode and most other agents. Not a user-level one")
		fmt.Fprintln(os.Stderr, "(~/.claude/CLAUDE.md, ~/.config/opencode/AGENTS.md): that loads for every session")
		fmt.Fprintln(os.Stderr, "on this machine, including sessions with no proxy in front of them at all. With the")
		fmt.Fprintln(os.Stderr, "note in place, the model understands the placeholder values it sees instead of")
		fmt.Fprintln(os.Stderr, "getting confused by them.")
		fmt.Fprintln(os.Stderr, "Run with --write <path> to append it directly, e.g.:")
		fmt.Fprintln(os.Stderr, "  redactproxy memory --write ./CLAUDE.md")
		fmt.Fprintln(os.Stderr, "  redactproxy memory --write ./AGENTS.md")
		return nil
	}

	wrote, err := appendClaudeMemoryIfAbsent(*write)
	if err != nil {
		return err
	}
	if note, err := readNote(*write); !wrote && err == nil && note.state != noteCurrent {
		fmt.Printf("%s already has this note, but not the current text; left unchanged\n", *write)
		fmt.Printf("to update it, run: redactproxy memory --update %s\n", *write)
		return nil
	}
	if wrote {
		fmt.Printf("appended the redactproxy memory snippet to %s\n", *write)
	} else {
		fmt.Printf("%s already has this note, left unchanged\n", *write)
	}
	return nil
}

// claudeMemoryMarker is checked for before appending, so re-running the
// wizard (explicitly supported; see its doc comment) or `memory --write`
// a second time doesn't pile up duplicate copies of the same note.
const claudeMemoryMarker = "Redaction proxy active (redactproxy)"

// appendClaudeMemoryIfAbsent appends claudeMemorySnippet to path unless
// it's already there (by marker, not exact byte match, so a
// hand-tweaked copy still counts as present). wrote is false when the
// marker was already found, not an error, just nothing to do.
func appendClaudeMemoryIfAbsent(path string) (wrote bool, err error) {
	if data, err := os.ReadFile(path); err == nil {
		if strings.Contains(string(data), claudeMemoryMarker) {
			return false, nil
		}
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("read %s: %w", path, err)
	}

	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, fmt.Errorf("create directory for %s: %w", path, err)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", path, err)
	}
	// Checked, not discarded: Close is where a buffered write error (a full
	// disk, an I/O error on a network-mounted home) actually surfaces, so
	// WriteString succeeding is not on its own enough to claim the note
	// reached the file. Reporting wrote=true here would print "appended the
	// redactproxy memory snippet to CLAUDE.md" for a file that never got it,
	// and the operator would have no reason to look again.
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			wrote = false
			err = fmt.Errorf("close %s: %w", path, cerr)
		}
	}()
	if _, err := f.WriteString("\n" + claudeMemorySnippet); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}
