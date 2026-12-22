package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// maxCheckBytes bounds the text `check` reads, as the proxy bounds a body.
const maxCheckBytes = 64 << 20

// runCheck prints a file or stdin as the provider would see it, under the
// engagement's rules. It works on a temporary token store: the
// engagement's own is held open by a running proxy, and a check should not
// use up its IPv4 placeholders.
func runCheck(args []string) error {
	fs := flag.NewFlagSet("redactproxy check", flag.ExitOnError)
	setUsage(fs)
	engagementFlag := fs.String("engagement", "", "engagement whose rules to use (default: this folder's; without one, the built-in detectors alone)")
	dataDir := fs.String("data-dir", "", "base directory for engagement data (default: $HOME/.redactproxy)")
	diff := fs.Bool("diff", false, "print only the lines that change, as they are and as they would be sent. The first of each pair holds the REAL values")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("usage: redactproxy check [--engagement name] [--diff] [file]; flags must come before the file")
	}

	cfg, err := checkRules(*engagementFlag, *dataDir)
	if err != nil {
		return err
	}
	in := io.Reader(os.Stdin)
	if name := fs.Arg(0); name != "" && name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }() // read side
		in = f
	} else if stdinIsTerminal() {
		fmt.Fprintln(os.Stderr, "reading from the terminal; end with Ctrl-D")
	}
	data, err := io.ReadAll(io.LimitReader(in, maxCheckBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxCheckBytes {
		return fmt.Errorf("the text is over %d MiB", maxCheckBytes>>20)
	}
	if !utf8.Valid(data) {
		return errors.New("the text is not valid UTF-8; an agent would not send it as it is, so there is nothing to compare")
	}
	return checkText(string(data), cfg, *diff, os.Stdout, os.Stderr)
}

// checkRules returns the rules of the engagement named, or of this
// folder's, without creating or remembering anything.
func checkRules(explicit, dataDir string) (*rules.Compiled, error) {
	name := explicit
	if name == "" {
		marked, ok, err := engagementFromMarker()
		if err != nil {
			return nil, err
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "no engagement in this folder: checking with the built-in detectors only, no block or allow entries")
			return (&rules.Config{}).Compile()
		}
		name = marked
	}
	known, err := listExistingEngagements(dataDir)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(known, name) {
		return nil, fmt.Errorf("no engagement %q; run `redactproxy wizard` to set one up", name)
	}
	path, err := rulesPathFor(dataDir, name)
	if err != nil {
		return nil, err
	}
	cfg, err := rules.Load(path)
	if err != nil {
		return nil, err
	}
	compiled, err := cfg.Compile()
	if err != nil {
		return nil, fmt.Errorf("%s is invalid: %w", path, err)
	}
	return compiled, nil
}

func checkText(text string, compiled *rules.Compiled, diff bool, out, info io.Writer) (err error) {
	dir, err := os.MkdirTemp("", "redactproxy-check-") // readable by its owner only
	if err != nil {
		return err
	}
	// It holds the real values found, so failing to remove it is an error.
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	store, err := tokenstore.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	store.SetExtendedIPv4Pool(true)

	engine := redact.New(store, buildDetectors(compiled)...)
	engine.SetAllowPatterns(effectiveAllowPatterns(compiled))
	engine.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	sent, err := engine.Tokenize(text)
	if err != nil {
		return fmt.Errorf("the proxy would block this text: %w", err)
	}

	w := bufio.NewWriter(out)
	if diff {
		writeChangedLines(w, text, sent)
	} else {
		_, _ = w.WriteString(sent) // Flush reports a failed write
	}
	if err := w.Flush(); err != nil {
		return err
	}

	entries, err := store.List()
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, e := range entries {
		counts[string(e.EntityType)]++
	}
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	slices.Sort(types)
	_, _ = fmt.Fprintln(info)
	if len(types) == 0 {
		_, _ = fmt.Fprintln(info, "Nothing would be replaced.")
	} else {
		_, _ = fmt.Fprintln(info, "Different values replaced, by type:")
		for _, t := range types {
			_, _ = fmt.Fprintf(info, "  %-20s %d\n", t, counts[t])
		}
	}
	_, _ = fmt.Fprintln(info, "Read the text for client data that is still there: only what a detector or a rule")
	_, _ = fmt.Fprintln(info, "finds is replaced. The placeholders differ from the ones a running proxy uses.")
	return nil
}

// writeChangedLines prints each line of text that differs in sent. A value
// spanning lines (a private key) can leave sent with fewer; then the
// changed middle is printed as one block.
func writeChangedLines(w *bufio.Writer, text, sent string) {
	a, b := strings.Split(text, "\n"), strings.Split(sent, "\n")
	print := func(n int, mark, line string) { _, _ = fmt.Fprintf(w, "%5d %s %s\n", n+1, mark, line) }
	if len(a) == len(b) {
		for i := range a {
			if a[i] != b[i] {
				print(i, "-", a[i])
				print(i, "+", b[i])
			}
		}
		return
	}
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	endA, endB := len(a), len(b)
	for endA > start && endB > start && a[endA-1] == b[endB-1] {
		endA--
		endB--
	}
	for i := start; i < endA; i++ {
		print(i, "-", a[i])
	}
	for i := start; i < endB; i++ {
		print(i, "+", b[i])
	}
}
