package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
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
	in, typed := io.Reader(os.Stdin), false
	if name := fs.Arg(0); name != "" && name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }() // read side
		in = f
	} else if stdinIsTerminal() {
		typed = true
		if runtime.GOOS == "windows" {
			fmt.Fprintln(os.Stderr, "Paste the text, then press Ctrl-Z and Enter")
		} else {
			fmt.Fprintln(os.Stderr, "Paste the text, then press Ctrl-D")
			in = &typedReader{in: os.Stdin}
		}
	}
	data, err := io.ReadAll(io.LimitReader(in, maxCheckBytes+1))
	if err != nil {
		return err
	}
	if typed {
		if len(data) > 0 && data[len(data)-1] != '\n' {
			fmt.Fprintln(os.Stderr) // the cursor still stands behind the typed text
		}
		// Before the checks below: a cut can split a character.
		if longestLine(string(data)) >= terminalLineLimit() {
			fmt.Fprintln(os.Stderr, "This line may have been cut off by the terminal. Save the text to a file and run: redactproxy check <file>")
		}
	}
	if len(data) > maxCheckBytes {
		return fmt.Errorf("the text is over %d MiB", maxCheckBytes>>20)
	}
	if !utf8.Valid(data) {
		return errors.New("the text is not valid UTF-8; an agent would not send it as it is, so there is nothing to compare")
	}
	text := string(data)
	if !typed {
		_, err := checkText(text, cfg, *diff, os.Stdout, os.Stderr)
		return err
	}
	fmt.Fprintln(os.Stderr, "Would be sent:")
	replaced, err := checkText(text, cfg, *diff, os.Stdout, os.Stderr)
	if err == nil && !replaced {
		printReservedHint(text)
	}
	return err
}

// typedReader reads what is typed into a terminal. The terminal hands over
// a line when Enter is pressed, or what there is of one at Ctrl-D: only a
// Ctrl-D on an empty line is an end of file. So text without a line break
// at its end means Ctrl-D, and is the end as well.
type typedReader struct {
	in   io.Reader
	left []byte
	done bool
}

func (r *typedReader) Read(p []byte) (int, error) {
	if len(r.left) == 0 {
		if r.done {
			return 0, io.EOF
		}
		// Larger than any terminal line, so a long one comes whole and is
		// not taken for the end.
		buf := make([]byte, 64<<10)
		n, err := r.in.Read(buf)
		if n == 0 || err != nil {
			return 0, err
		}
		r.left = buf[:n]
		r.done = buf[n-1] != '\n'
	}
	n := copy(p, r.left)
	r.left = r.left[n:]
	return n, nil
}

// terminalLineLimit is how many characters of one line a terminal takes.
// It drops the rest without a word.
func terminalLineLimit() int {
	if runtime.GOOS == "darwin" {
		return 1023
	}
	return 4095
}

func longestLine(text string) int {
	longest := 0
	for line := range strings.SplitSeq(text, "\n") {
		longest = max(longest, len(line))
	}
	return longest
}

var (
	reservedNameRe = regexp.MustCompile(`(?i)\bexample\.(?:com|net|org)\b`)
	reservedIPRe   = regexp.MustCompile(`\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b`)
)

// printReservedHint explains why a text tried out with a documentation
// name or address comes back unchanged.
func printReservedHint(text string) {
	if name := reservedNameRe.FindString(text); name != "" {
		fmt.Fprintf(os.Stderr, "%s is a reserved documentation name, so it is left as it is. Try a real-looking domain such as acmebank.com.\n", strings.ToLower(name))
	} else if ip := reservedIPRe.FindString(text); ip != "" {
		fmt.Fprintf(os.Stderr, "%s is a reserved documentation address, so it is left as it is. Try a real-looking address such as 10.20.30.40.\n", ip)
	}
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

// checkText writes text as it would be sent to out and a summary to info,
// and reports whether anything was replaced.
func checkText(text string, compiled *rules.Compiled, diff bool, out, info io.Writer) (replaced bool, err error) {
	dir, err := os.MkdirTemp("", "redactproxy-check-") // readable by its owner only
	if err != nil {
		return false, err
	}
	// It holds the real values found, so failing to remove it is an error,
	// and it must go when the output is cut off or on Ctrl-C too.
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	signal.Ignore(syscall.SIGPIPE) // a closed pipe is a failed write, below
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	go func() {
		<-stop
		_ = os.RemoveAll(dir)
		os.Exit(130)
	}()
	store, err := tokenstore.Open(filepath.Join(dir, "tokens.db"))
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	store.SetExtendedIPv4Pool(true)

	engine := redact.New(store, buildDetectors(compiled)...)
	engine.SetAllowPatterns(effectiveAllowPatterns(compiled))
	engine.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	sent, err := engine.Tokenize(text)
	if err != nil {
		return false, fmt.Errorf("the proxy would block this text: %w", err)
	}

	w := bufio.NewWriter(out)
	if diff {
		writeChangedLines(w, text, sent)
	} else {
		_, _ = w.WriteString(sent) // Flush reports a failed write
	}
	if err := w.Flush(); errors.Is(err, syscall.EPIPE) {
		return false, nil // whoever read it has seen enough
	} else if err != nil {
		return false, err
	}

	entries, err := store.List()
	if err != nil {
		return false, err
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
	_, _ = fmt.Fprintln(info, "Read the text for sensitive data that is still there: only what a detector or a rule")
	_, _ = fmt.Fprintln(info, "finds is replaced. The placeholders differ from the ones a running proxy uses.")
	return len(types) > 0, nil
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
