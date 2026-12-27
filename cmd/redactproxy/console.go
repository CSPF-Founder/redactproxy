package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// startConsole reads simple admin commands from the proxy's own stdin
// while it keeps running, operating directly on the already-open Store
// and the already-resolved rulesPath: no second process ever needs to
// open tokens.db (sidesteps bbolt's single-writer lock entirely) or
// edit rules.json (which already works live from a separate terminal
// too, since it's a plain polled file, not lock-held; this is purely
// for convenience/parity, not a technical requirement the way the
// token commands are). Either way, editing here means never having to
// stop a live session (which would drop whatever Claude Code request is
// in flight and force it to time out) just to inspect or fix a rule or
// a token mapping.
//
// Only activates when stdin is a real interactive terminal: never for a
// `nohup`/systemd/background launch, both because there's no operator
// there to type into it, and because treating arbitrary redirected or
// piped stdin as commands would be a surprising, unintended side effect
// for a non-interactive launch.
//
// A launch with `&` from an interactive shell keeps the terminal as
// stdin but runs as a background job, and a background job that reads
// the terminal is stopped by the kernel (SIGTTIN), proxy and all. So
// the console ignores SIGTTIN and reads only while the proxy is the
// terminal's foreground job: in the background it waits, and after `fg`
// it starts reading.
func startConsole(store *tokenstore.Store, engagement, dbPath, rulesPath string) {
	if !stdinIsTerminal() {
		return
	}
	ignoreBackgroundTerminalRead()
	fmt.Fprintln(os.Stderr, `Type here any time without stopping the proxy: "show", "remove <value>", "rules ...", "help".`)
	go consoleLoop(os.Stdin, stdinIsForeground, consoleForegroundPoll, func(line string) {
		handleConsoleLine(store, engagement, dbPath, rulesPath, line)
	})
}

// consoleForegroundPoll is how often a backgrounded console checks
// whether it has been brought to the foreground.
const consoleForegroundPoll = 250 * time.Millisecond

// consoleLoop hands each non-empty line read from r to handle. It reads
// only while foreground reports true, polling every poll until it does.
// A read error while in the background (EIO, since SIGTTIN is ignored)
// sends it back to waiting; end of input or any other error ends it.
func consoleLoop(r io.Reader, foreground func() bool, poll time.Duration, handle func(string)) {
	br := bufio.NewReader(r)
	var pending strings.Builder
	for {
		for !foreground() {
			time.Sleep(poll)
		}
		chunk, err := br.ReadString('\n')
		pending.WriteString(chunk)
		if err == nil {
			if line := strings.TrimSpace(pending.String()); line != "" {
				handle(line)
			}
			pending.Reset()
			continue
		}
		if errors.Is(err, io.EOF) {
			if line := strings.TrimSpace(pending.String()); line != "" {
				handle(line)
			}
			return
		}
		if foreground() {
			return // a real read error, not a background one
		}
	}
}

func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(info, null) {
		return false // a character device too, with nobody at it
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func stderrIsTerminal() bool {
	info, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

const (
	ansiRed   = "\x1b[31m"
	ansiReset = "\x1b[0m"
)

// coloredWarnWriter wraps an io.Writer (stderr) and highlights WARN/
// ERROR-level slog lines in red. Plain slog.TextHandler output makes a
// WARN line look exactly like the INFO lines around it at a glance,
// easy to miss the one time it actually matters (e.g. the cwd-leak
// check in warnIfCWDMayLeak, which exists specifically so a human
// notices it). Only ever constructed when stderrIsTerminal() is true
// (see its call site), so this never injects raw ANSI escape codes into
// a redirected log file or piped consumer, the same reasoning
// startConsole already applies to stdin.
//
// slog.TextHandler builds one full formatted line per record and
// issues exactly one Write call for it (a documented stdlib
// implementation detail, not incidental), so checking each Write's
// payload for " level=WARN "/" level=ERROR " correctly identifies
// whole log lines, not arbitrary byte fragments.
type coloredWarnWriter struct {
	w io.Writer
}

func (c coloredWarnWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(" level=WARN ")) || bytes.Contains(p, []byte(" level=ERROR ")) {
		colored := append([]byte(ansiRed), p...)
		colored = append(colored, []byte(ansiReset)...)
		if _, err := c.w.Write(colored); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.w.Write(p)
}

func handleConsoleLine(store *tokenstore.Store, engagement, dbPath, rulesPath, line string) {
	fields := strings.Fields(line)
	if fields[0] == "tokens" && len(fields) > 1 && (fields[1] == "remove" || fields[1] == "show") {
		fields = fields[1:] // as it is typed in a shell
	}
	switch fields[0] {
	case "show", "tokens":
		if err := printTokens(store, engagement, dbPath); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
	case "remove":
		if len(fields) < 2 {
			fmt.Println(`usage: remove <real-value>`)
			return
		}
		if err := removeToken(store, unquote(strings.Join(fields[1:], " ")), "show"); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
	case "rules":
		handleRulesConsoleLine(engagement, rulesPath, fields[1:])
	case "help":
		fmt.Println(`token commands: show | remove <real-value>
rules commands: rules show | rules enable <category> | rules disable <category>
                | rules block <value> | rules allow <value> | rules remove <value>
                | rules attachments|images|video|audio allow|block
  (rules block/allow here take one plain value: no --regex, --domain,
  --label or --note, and the engagement is this proxy's; use the standalone
  "redactproxy rules block/allow" command for those)`)
	default:
		fmt.Printf("unknown command %q; type \"help\"\n", fields[0])
	}
}

// handleRulesConsoleLine dispatches the "rules ..." console commands to
// the exact same core functions the standalone `redactproxy rules`
// subcommands use (rules_cmd.go), no separate logic to keep in sync.
// block/allow here are deliberately the simplified form: everything
// after the verb is joined back into one literal value (no --regex/--note
// flag parsing in this quick console syntax); an operator who needs
// those uses the standalone CLI form in a second terminal instead.
func handleRulesConsoleLine(engagement, rulesPath string, args []string) {
	if len(args) == 0 {
		fmt.Println(`usage: rules show | rules enable <category> | rules disable <category> | rules block <value> | rules allow <value> | rules remove <value> | rules attachments|images|video|audio allow|block`)
		return
	}
	verb, rest := args[0], args[1:]
	var err error
	switch verb {
	case "show":
		err = showRulesCore(engagement, rulesPath)
	case "enable":
		err = requireOneArg(rest, "rules enable <category>", func(v string) error {
			return toggleCategoryCore(rulesPath, v, true)
		})
	case "disable":
		err = requireOneArg(rest, "rules disable <category>", func(v string) error {
			return toggleCategoryCore(rulesPath, v, false)
		})
	case "block", "allow":
		if flag, ok := firstRuleFlag(rest); ok {
			fmt.Printf("the console's rules %s takes no flags (%s would be saved as text); use \"redactproxy rules %s ...\" in another terminal (the console always works on this proxy's engagement)\n", verb, flag, verb)
			return
		}
		err = requireOneArg(rest, "rules "+verb+" <value>", func(v string) error {
			if verb == "block" && isShortValue(v) {
				return fmt.Errorf("%s To add it anyway, run in another terminal: redactproxy rules block --force %q", shortValueWarning(v), v)
			}
			return addRuleValueCore(rulesPath, ruleAddRequest{Value: v, Allow: verb == "allow"})
		})
	case "remove":
		err = requireOneArg(rest, "rules remove <value>", func(v string) error {
			return removeRuleValueCore(rulesPath, v)
		})
	case "attachments", "images", "video", "audio":
		err = requireOneArg(rest, "rules "+verb+" allow|block", func(v string) error {
			return setMediaCore(rulesPath, verb, v)
		})
	default:
		fmt.Printf("unknown rules command %q; type \"help\"\n", verb)
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
}

// isRuleFlag reports whether s is one of the standalone rules command's
// flags (--regex, --domain, --label, --note, --force, --engagement, --data-dir, with any
// number of dashes, any letter case, with or without "=value") or a bare
// "--", none of which the console takes. Other values that start with
// "-" stay allowed: Claude Code's project folder names look like
// "-home-you-clients-acme".
func isRuleFlag(s string) bool {
	if !strings.HasPrefix(s, "-") {
		return false
	}
	name, _, _ := strings.Cut(strings.TrimLeft(s, "-"), "=")
	switch strings.ToLower(name) {
	case "":
		return len(s) > 1 // "--", but a lone "-" is ordinary text
	case "regex", "domain", "label", "note", "engagement", "data-dir", "force":
		return true
	}
	return false
}

// firstRuleFlag returns the first word of words that isRuleFlag refuses.
// Every word is checked, not only the first: "Foo --regex" would
// otherwise be saved as the literal "Foo --regex" and never match Foo.
// A bare "--" is refused only first, where it can only be meant as the
// end of flags; later it is ordinary text ("Wayne -- Enterprises").
func firstRuleFlag(words []string) (string, bool) {
	for i, w := range words {
		if i > 0 && strings.Trim(w, "-") == "" {
			continue
		}
		if isRuleFlag(w) {
			return w, true
		}
	}
	return "", false
}

// requireOneArg joins fields back into a single value (so a value with
// spaces, e.g. "Xyz Example Corp", doesn't need console-side quoting rules) and
// calls fn with it, or prints a usage hint if fields is empty.
func requireOneArg(fields []string, usage string, fn func(value string) error) error {
	if len(fields) == 0 {
		fmt.Println("usage:", usage)
		return nil
	}
	return fn(unquote(strings.Join(fields, " ")))
}

// unquote removes one pair of matching quotes around v. The standalone
// command needs them for a value with spaces, so they're typed here from
// habit, and saved as part of the value they'd stop it ever matching:
// the console's `rules block "Acme Corp"` blocked the text "Acme Corp"
// with its quotes, and Acme Corp itself went out unredacted.
func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}
