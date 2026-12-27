package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// warnDroppedCategories prints a one-line stderr notice for every
// category key EnsureAllCategories dropped from rules.json. A dropped
// key is either a genuinely-retired category (silent-by-design in the
// common case) or a hand-edited case typo on an otherwise-live category:
// the two are indistinguishable here, and a silently-reverted typo on
// a file whose entire premise is "safe to hand-edit" is exactly the
// trap worth flagging. Called from every path that actually persists
// the reconciled result; read-only callers may still call it since it's
// just a stderr note, not a write.
func warnDroppedCategories(dropped []string) {
	for _, key := range dropped {
		fmt.Fprintf(os.Stderr, "note: rules.json had a category %q this build doesn't recognize, so it was dropped. If it was meant to match an existing category, check for a typo (case matters) and run the command again. Otherwise this is expected, and the category was retired in a newer build. See `redactproxy rules show` for the current list.\n", key)
	}
}

// withRulesLock is rules.WithLock for a command: what fn writes to out is
// printed once the lock is released. Printing can end the process (a
// closed pipe, as in "rules show | head"), which must not happen halfway
// through a change.
func withRulesLock(path string, fn func(out io.Writer) error) error {
	var out bytes.Buffer
	err := rules.WithLock(path, func() error { return fn(&out) })
	if _, werr := os.Stdout.Write(out.Bytes()); err == nil {
		err = werr
	}
	return err
}

func sayf(out io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(out, format, args...) } // a buffer, or stdout
func sayln(out io.Writer, args ...any)               { _, _ = fmt.Fprintln(out, args...) }

// runRules implements `redactproxy rules <subcommand>`. Two clearly
// separate target kinds, kept as separate commands rather than one
// "smart" unified verb that guesses which you mean from the argument:
// enable/disable operate on a named CATEGORY (built-in detectors, and
// the built-in allowlist exceptions; see redact.CategoryAllowlist);
// block/allow/remove operate on a literal VALUE or regex an operator
// adds by hand. Auto-detecting which one an argument is (e.g. "is 'pan'
// a category name or a literal string?") was considered and rejected.
// That ambiguity is exactly the trap matchesKnownCategoryName's note
// guards against: an operator running `block pan` meaning to exempt the
// india_pii.pan detector would otherwise get a literal, dangerously
// over-broad "pan" substring block instead, with nothing flagging the
// mismatch.
func runRules(args []string) error {
	if len(args) == 0 {
		printRulesUsage()
		return nil
	}
	switch args[0] {
	case "show":
		return rulesShow(args[1:])
	case "validate":
		return rulesValidate(args[1:])
	case "enable":
		return rulesToggleCategory(args[1:], true)
	case "disable":
		return rulesToggleCategory(args[1:], false)
	case "block":
		return rulesAdd(args[1:], false)
	case "allow":
		return rulesAdd(args[1:], true)
	case "remove":
		return rulesRemove(args[1:])
	case "attachments", "images", "video", "audio":
		return rulesMedia(args[0], args[1:])
	case "-h", "-help", "--help", "help":
		printRulesUsage()
		return nil
	default:
		if strings.HasPrefix(args[0], "-") {
			return fmt.Errorf("no rules subcommand given (got the flag %q first); the subcommand (show, validate, enable, disable, block, allow, remove, attachments, images, video, or audio) must come immediately after \"rules\", before any flags, e.g. \"redactproxy rules show --engagement foo\"", args[0])
		}
		return fmt.Errorf("unknown rules subcommand %q (want show, validate, enable, disable, block, allow, remove, attachments, images, video, or audio; run `redactproxy rules` with no arguments for details)", args[0])
	}
}

func printRulesUsage() {
	fmt.Println(`redactproxy rules: inspect or edit a saved rules.json. Changes reach an
already-running proxy for the same engagement within a couple of seconds, with
no restart needed, since rules.json isn't lock-held the way tokens.db is. The
same commands also work typed directly into a running proxy's own console,
where block and allow take a plain literal value only (no --regex, --domain,
--label or --note).

There are two kinds of thing you can name here. They're always separate
commands, never guessed from the argument, since guessing wrong would
silently do the wrong thing:

  A CATEGORY: a built-in detector ("cloud.aws") or built-in exception
  ("allowlist.wellknown_platforms"); see the list ` + "`rules show`" + ` prints.
    redactproxy rules enable  [--engagement NAME] [--data-dir DIR] <category>
    redactproxy rules disable [--engagement NAME] [--data-dir DIR] <category>
      a bare prefix ("cloud") switches every subcategory under it.

  A VALUE: a literal string or (--regex) pattern you add by hand.
    redactproxy rules block  [--engagement NAME] [--data-dir DIR] [--regex] [--domain] [--label WORD] [--note "..."] <value>
      always redact this: matches ANY text CONTAINING it (case-insensitive
      substring), so "XyzExampleCorp" also catches "XyzExampleCorporation".
      A --regex value is used as written: case-sensitive unless it starts
      with (?i). --domain treats the value as a base domain, so its subdomains, emails
      and URLs get domain-shaped placeholders too.
      --label says what the value is, in 2 to 20 letters: with "--label name"
      its placeholder is tok-blocked-name-<hex>, so the model knows it is a
      name. The label is sent to the provider, the note is not. On a value
      that is in the list already, it adds or changes the label.
    redactproxy rules allow  [--engagement NAME] [--data-dir DIR] [--regex] [--note "..."] <value>
      never redact this: matches ONLY this EXACT value (case-insensitive),
      deliberately narrower than block since this reduces protection. A
      domain also covers the hosts under it ("mylab.internal" covers
      "box.mylab.internal"); a host covers only that host. A --regex allow
      entry is used as written (unanchored, case-sensitive) against what a
      detector found (a domain, email, IP or secret), never a whole host
      name: "dev" would exempt any of those containing "dev", so anchor it,
      e.g. '^mylab\.internal$'.
    redactproxy rules remove [--engagement NAME] [--data-dir DIR] <value>
      removes the value from block and/or allow, whichever it's in.

  ATTACHMENTS, IMAGES, VIDEO AND AUDIO: a PDF or another file, an image, a
  video or a recording, whose contents the proxy cannot read, so cannot
  redact. Text around and inside attachments is redacted either way.
    redactproxy rules attachments [--engagement NAME] [--data-dir DIR] allow|block
    redactproxy rules images      [--engagement NAME] [--data-dir DIR] allow|block
    redactproxy rules video       [--engagement NAME] [--data-dir DIR] allow|block
    redactproxy rules audio       [--engagement NAME] [--data-dir DIR] allow|block
      block (the default) refuses any request carrying one; allow sends
      them as they are.

Also: ` + "`rules validate`" + ` (checks rules.json without starting the proxy).

An Allow entry always overrides a Block entry for the same value, with no
exception, so ` + "`block`" + `/` + "`allow`" + ` refuse to add a value already covered by the
OTHER list (it would silently have no effect), and ` + "`rules show`" + ` flags any
existing pair like that.

--engagement only needs to be given explicitly once per folder (or via
'redactproxy wizard'); it's then remembered in .redactproxy-engagement.

Examples:
  redactproxy rules disable india_pii.pan
  redactproxy rules block "XyzExampleCorp"
  redactproxy rules block --label name "Maria Quill"
  redactproxy rules block --regex --note "customer VPN range" '10\.42\.\d+\.\d+'
  redactproxy rules allow "mylab.internal"
  redactproxy rules remove "XyzExampleCorp"`)
}

func rulesShow(args []string) error {
	engagement, path, err := newEngagementFlags("redactproxy rules show").parseExisting(args, false, rulesPathFor)
	if err != nil {
		return err
	}
	return showRulesCore(engagement, path)
}

// showRulesCore is rulesShow's actual work, taking an already-resolved
// engagement/path so it can also be called from the running proxy's
// own console (console.go), which already has both in scope; same
// split as tokens_cmd.go's printTokens/removeToken. Deliberately
// read-only: it runs EnsureAllCategories in memory so what's printed is
// always complete even against a stale/hand-trimmed file, but never
// writes that back to disk, since a "show" command silently rewriting the
// file would be a surprising side effect for something that reads as
// pure inspection.
func showRulesCore(engagement, path string) error {
	cfg, err := rules.Load(path)
	if err != nil {
		return err
	}
	_, dropped := cfg.EnsureAllCategories(redact.AllCategoryInfo())
	warnDroppedCategories(dropped)

	fmt.Printf("rules for engagement %q\n%s\n\n", engagement, path)

	printCategories(cfg.Categories)
	fmt.Println()
	printEntries("Block", cfg.Block, cfg.Allow, true)
	fmt.Println()
	printEntries("Allow", cfg.Allow, cfg.Block, false)
	fmt.Println()
	for _, kind := range mediaKindOrder {
		fmt.Printf("%s: %s\n", mediaKinds[kind].label, mediaSetting(cfg, kind))
	}
	return nil
}

// mediaKindOrder is the order rules show lists the media settings in.
var mediaKindOrder = []string{"attachments", "images", "video", "audio"}

// mediaKinds are the settings `rules attachments|images|video|audio`
// change: for each, how rules show describes it, and its field.
var mediaKinds = map[string]struct {
	label string
	field func(*rules.Config) *string
}{
	"attachments": {"File attachments (PDFs and other files the proxy cannot redact)", func(c *rules.Config) *string { return &c.Attachments }},
	"images":      {"Images (screenshots and pictures, which can show sensitive data)", func(c *rules.Config) *string { return &c.Images }},
	"video":       {"Video (which can show sensitive data)", func(c *rules.Config) *string { return &c.Video }},
	"audio":       {"Audio (recorded speech, which can name clients and hosts)", func(c *rules.Config) *string { return &c.Audio }},
}

// mediaSetting is one of cfg's media settings as rules show prints it.
func mediaSetting(cfg *rules.Config, kind string) string {
	if rules.MediaBlocked(*mediaKinds[kind].field(cfg)) {
		return "block (requests carrying one are refused)"
	}
	return "allow (sent as they are)"
}

func rulesMedia(kind string, args []string) error {
	ef := newEngagementFlags("redactproxy rules " + kind)
	_, path, err := ef.parse(args, rulesPathFor)
	if err != nil {
		return err
	}
	if ef.fs.NArg() != 1 {
		return fmt.Errorf("usage: redactproxy rules %s allow|block; flags must come before the value", kind)
	}
	return setMediaCore(path, kind, ef.fs.Arg(0))
}

// setMediaCore sets one of the engagement's media settings (kind)
// to value, "allow" or "block". Split out so the running proxy's console
// can call it too; see showRulesCore.
func setMediaCore(path, kind, value string) error {
	mk, ok := mediaKinds[kind]
	if !ok {
		return fmt.Errorf("unknown setting %q", kind)
	}
	if value != rules.MediaAllow && value != rules.MediaBlock {
		return fmt.Errorf("%s must be %q or %q, not %q", kind, rules.MediaAllow, rules.MediaBlock, value)
	}
	return withRulesLock(path, func(out io.Writer) error {
		cfg, err := rules.Load(path)
		if err != nil {
			return err
		}
		// Compared with what is written, so "block" on an unset setting
		// (block by default) is saved explicitly.
		field := mk.field(cfg)
		if *field == value {
			sayf(out, "%s are already set to %s, nothing to do\n", kind, value)
			return nil
		}
		*field = value
		if err := cfg.Save(path); err != nil {
			return err
		}
		sayf(out, "%s: %s\n", mk.label, mediaSetting(cfg, kind))
		sayln(out, "if redactproxy is already running for this engagement, this applies within a couple of seconds, no restart needed")
		return nil
	})
}

// printCategories prints every category's current state, description,
// and (where present) warning, a single unified listing, since
// rules.Config.Categories (after EnsureAllCategories) is itself the
// complete source of truth for what's available and what's currently
// on/off.
func printCategories(categories map[string]rules.CategoryState) {
	fmt.Println("Categories:")
	names := make([]string, 0, len(categories))
	for name := range categories {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		state := categories[name]
		mark := "✓ enabled "
		if !state.Enabled {
			mark = "✗ disabled"
		}
		fmt.Printf("  [%s] %-40s %s\n", mark, name, state.Description)
		if state.Warning != "" {
			fmt.Printf("             ⚠ %s\n", state.Warning)
		}
	}
}

// printEntries prints one list's entries. When entries is the Block
// list, flags any entry shadowed by a same-value Allow entry. An
// Allow entry always overrides a Block entry for the same value with
// no exception (see internal/redact's Engine.filterAllowed), so a
// shadowed Block entry currently does nothing at all. This is
// deliberately one-directional: an Allow entry is NEVER shadowed by a
// same-value Block entry (Allow always wins, so it always has its
// intended effect); canShadowedByOpposite is false when printing the
// Allow list for exactly that reason, not a symmetric check. Makes an
// already-stale contradictory pair visible in `rules show` without
// already knowing to look for it.
func printEntries(label string, entries, opposite []rules.Entry, canBeShadowedByOpposite bool) {
	if len(entries) == 0 {
		fmt.Printf("%s: (none)\n", label)
		return
	}
	fmt.Printf("%s:\n", label)
	for _, e := range entries {
		kind := "string"
		if e.Regex {
			kind = "regex"
		}
		line := fmt.Sprintf("  - [%s] %q", kind, e.Value)
		if e.Label != "" {
			line += "  label: " + strings.ToLower(e.Label)
		}
		if e.Note != "" {
			line += fmt.Sprintf("  (%s)", e.Note)
		}
		if canBeShadowedByOpposite {
			if _, shadowed := rules.FindEntry(opposite, e.Value); shadowed {
				line += "  ⚠ has NO effect: an Allow entry for the same value always overrides Block"
			}
		}
		fmt.Println(line)
	}
}

func rulesValidate(args []string) error {
	_, path, err := newEngagementFlags("redactproxy rules validate").parseExisting(args, false, rulesPathFor)
	if err != nil {
		return err
	}
	cfg, err := rules.Load(path)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("INVALID: %w", err)
	}

	known := map[string]bool{}
	for _, info := range redact.AllCategoryInfo() {
		known[info.Name()] = true
	}
	unknown := 0
	for name := range cfg.Categories {
		if !known[name] {
			fmt.Printf("WARNING: %q is not a known category or category.subcategory; it will be removed the next time this file is written\n", name)
			unknown++
		}
	}

	for _, e := range cfg.Block {
		if e.Label == "" {
			continue
		}
		if i := slices.IndexFunc(cfg.Block, func(other rules.Entry) bool { return rules.LabelMatches(strings.ToLower(e.Label), other) }); i >= 0 {
			fmt.Printf("WARNING: the label %q of %q is not used, since the block entry %q hides that word\n", e.Label, e.Value, cfg.Block[i].Value)
		}
	}

	disabledCount := 0
	for _, state := range cfg.Categories {
		if !state.Enabled {
			disabledCount++
		}
	}
	fmt.Printf("OK: %s is valid: %d categor%s (%d disabled), %d block entries, %d allow entries", path, len(cfg.Categories), plural(len(cfg.Categories)), disabledCount, len(cfg.Block), len(cfg.Allow))
	if unknown > 0 {
		fmt.Printf(" (%d unknown category name(s), see warnings above)", unknown)
	}
	fmt.Println()
	return nil
}

// rulesToggleCategory implements `rules enable`/`rules disable`.
func rulesToggleCategory(args []string, enable bool) error {
	verb := "disable"
	if enable {
		verb = "enable"
	}
	ef := newEngagementFlags("redactproxy rules " + verb)
	_, path, err := ef.parse(args, rulesPathFor)
	if err != nil {
		return err
	}
	if ef.fs.NArg() != 1 {
		return fmt.Errorf("usage: redactproxy rules %s <category> (run `redactproxy rules show` for the list of category names); flags must come before the value, e.g. \"rules %s --engagement foo cloud.aws\", not \"rules %s cloud.aws --engagement foo\"", verb, verb, verb)
	}
	return toggleCategoryCore(path, ef.fs.Arg(0), enable)
}

// toggleCategoryCore is rulesToggleCategory's actual work, taking an
// already-resolved path so the console can call it too; see
// showRulesCore's doc comment for why this split exists.
//
// category can be an exact leaf ("cloud.aws", checked first) or a bare
// prefix ("cloud", matched against every "cloud.*" leaf). Toggling a
// bare category affects every subcategory under it in one call, same
// UX this always had, just expanding across the dense Categories map
// instead of appending/removing one sparse string.
func toggleCategoryCore(path, category string, enable bool) error {
	verb := "disable"
	if enable {
		verb = "enable"
	}

	// Whole Load-inspect-modify-Save cycle under one lock; see
	// rules.WithLock's doc comment for the concurrent-writer data-loss
	// this closes.
	return withRulesLock(path, func(out io.Writer) error {
		cfg, err := rules.Load(path)
		if err != nil {
			return err
		}
		_, dropped := cfg.EnsureAllCategories(redact.AllCategoryInfo())
		warnDroppedCategories(dropped)

		var targets []string
		if _, ok := cfg.Categories[category]; ok {
			targets = []string{category}
		} else {
			prefix := category + "."
			for name := range cfg.Categories {
				if strings.HasPrefix(name, prefix) {
					targets = append(targets, name)
				}
			}
			slices.Sort(targets)
		}
		if len(targets) == 0 {
			return fmt.Errorf("%q is not a known category or category.subcategory; run `redactproxy rules show` for the list", category)
		}

		var toggled []string
		for _, name := range targets {
			state := cfg.Categories[name]
			if state.Enabled == enable {
				continue
			}
			state.Enabled = enable
			cfg.Categories[name] = state
			toggled = append(toggled, name)
		}

		if len(toggled) == 0 {
			sayf(out, "%q is already %sd, nothing to do\n", category, verb)
			return nil
		}

		if err := cfg.Save(path); err != nil {
			return err
		}
		if len(toggled) == 1 && toggled[0] == category {
			sayf(out, "%sd %q\n", verb, category)
		} else {
			sayf(out, "%sd %d categor%s under %q: %s\n", verb, len(toggled), plural(len(toggled)), category, strings.Join(toggled, ", "))
		}
		sayln(out, "if redactproxy is already running for this engagement, this applies within a couple of seconds, no restart needed")
		return nil
	})
}

func rulesAdd(args []string, allow bool) error {
	name := "block"
	if allow {
		name = "allow"
	}
	ef := newEngagementFlags("redactproxy rules " + name)
	isRegex := ef.fs.Bool("regex", false, "treat the value as a regular expression instead of a literal string")
	domainHelp := "value"
	if allow {
		domainHelp = "not for allow entries, and refused here: an allow entry on a domain already covers the hosts under it. On block, the value"
	}
	isDomain := ef.fs.Bool("domain", false, domainHelp+" is a domain, so it gets the same structure-preserving token treatment as any domain this tool finds on its own, everywhere it appears (subdomains, emails, URLs included), not just this exact literal text. Pass the BASE domain only (no \"www.\", no subdomain)")
	note := ef.fs.String("note", "", "optional note explaining why this entry exists")
	labelHelp := "a word of 2 to 20 letters a-z that says what the value is, such as name, address or zipcode. The placeholder shows it (tok-blocked-name-<hex>), so it is sent to the provider; the note is not. Adds or changes the label of a value that is in the list already"
	if allow {
		labelHelp = "not for allow entries, and refused here"
	}
	label := ef.fs.String("label", "", labelHelp)
	force := ef.fs.Bool("force", false, "add a block value of one or two characters without asking; it also matches inside other words")
	engagement, path, err := ef.parse(args, rulesPathFor)
	if err != nil {
		return err
	}
	labelled := false
	ef.fs.Visit(func(f *flag.Flag) { labelled = labelled || f.Name == "label" })
	switch {
	case labelled && allow:
		return fmt.Errorf("--label is for block entries only: an allowed value has no placeholder")
	case labelled && *isDomain:
		return fmt.Errorf("--label does not go with --domain: a domain's placeholder has the shape of a domain")
	}
	if ef.fs.NArg() != 1 {
		// Go's flag package stops parsing flags at the first non-flag
		// argument, so a value typed before its flags (e.g. "rules block
		// widgetcorp.do --domain") leaves "--domain" as a second, unwanted
		// positional argument here rather than being recognized as a
		// flag at all -- NArg() ends up 2, not 1, with no indication of
		// why. Naming the actual ordering rule directly, rather than just
		// repeating the usage string, is the difference between this
		// error teaching the fix and just repeating the same command
		// shape that already failed.
		if allow {
			return fmt.Errorf("usage: redactproxy rules allow [--regex] [--note \"...\"] <value>; flags must come before the value, e.g. \"rules allow --regex '^mylab\\.internal$'\", not \"rules allow '^mylab\\.internal$' --regex\"")
		}
		return fmt.Errorf("usage: redactproxy rules block [--regex] [--domain] [--label WORD] [--note \"...\"] <value>; flags must come before the value, e.g. \"rules block --domain widgetcorp.do\", not \"rules block widgetcorp.do --domain\"")
	}
	if value := ef.fs.Arg(0); !allow && !*isRegex && !*force && isShortValue(value) {
		if !stdinIsTerminal() {
			return fmt.Errorf("%s Nothing was added; use --force to add it anyway", shortValueWarning(value))
		}
		fmt.Println(shortValueWarning(value))
		if !promptYesNo(bufio.NewReader(os.Stdin), "Add it anyway?", false) {
			fmt.Println("nothing was added")
			return nil
		}
	}
	value := ef.fs.Arg(0)
	if *isDomain && !allow && !*isRegex {
		domain, err := cleanDomain(value)
		if err != nil {
			return err
		}
		if domain != value {
			fmt.Printf("taking %q as %q\n", value, domain)
		}
		value = domain
	}
	req := ruleAddRequest{
		Value:    value,
		Allow:    allow,
		Regex:    *isRegex,
		IsDomain: *isDomain,
		Note:     *note,
	}
	if !labelled {
		return addRuleValueCore(path, req)
	}
	req.Label = strings.ToLower(*label)
	if err := rules.CheckLabel(req.Label, rules.Entry{Value: value, Regex: *isRegex}); err != nil {
		return err
	}
	if err := addRuleValueCore(path, req); err != nil {
		return err
	}
	dbPath, err := tokensDBPathFor(*ef.dataDir, engagement)
	if err != nil {
		return err
	}
	command := "redactproxy tokens remove --engagement " + shellWord(engagement)
	if *ef.dataDir != "" {
		command += " --data-dir " + shellWord(*ef.dataDir)
	}
	return tellKeptPlaceholders(path, dbPath, command, req)
}

// tellKeptPlaceholders says which spellings of a value that was just given a
// label have a placeholder without it, and how to give them a new one. A
// value keeps the placeholder it has: with two for one value, the model
// would take it for two.
func tellKeptPlaceholders(path, dbPath, command string, req ruleAddRequest) error {
	cfg, err := rules.Load(path)
	if err != nil {
		return err
	}
	entry, found := rules.FindEntry(cfg.Block, req.Value)
	if !found {
		return nil // removed again meanwhile
	}
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil
	}
	entries, err := tokenstore.ReadEntries(dbPath)
	if tokenstore.IsLockTimeout(err) {
		fmt.Printf("The proxy is running, so this command could not look whether %q has a placeholder already.\n", req.Value)
		fmt.Println("A value that has one keeps it. For a new one with the label, type in the proxy's own terminal,")
		fmt.Printf("for each spelling that \"show\" lists there: remove %s\n", shownValue(req.Value))
		return nil
	}
	if err != nil {
		return fmt.Errorf("the label is set, but the token store could not be read: %w", err)
	}
	const prefix = tokenstore.TokenCustomBlockPrefix
	var kept []tokenstore.Entry
	for _, e := range entries {
		if strings.HasPrefix(e.Token, prefix) && !strings.HasPrefix(e.Token, prefix+req.Label+"-") && entry.IsWhole(e.Real) {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	fmt.Println("A value that already has a placeholder keeps it:")
	for _, e := range kept {
		fmt.Printf("  %s -> %s\n", shownValue(e.Real), e.Token)
	}
	fmt.Println("For a new one with the label, stop the proxy and run:")
	for _, e := range kept {
		word := e.Token // "tokens remove" takes this too
		if plainWordsRe.MatchString(e.Real) {
			word = `"` + e.Real + `"`
		}
		fmt.Printf("  %s %s\n", command, word)
	}
	return nil
}

// plainWordsRe matches a value that any shell takes as it is in double quotes.
var plainWordsRe = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} .,:;/@#&()'_+-]{0,200}$`)

// schemeRe is the start of a URL.
var schemeRe = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//`)

// cleanDomain returns the domain in what was typed for one: a URL, an email
// address or "*.acme.com". Another name, such as "Acme Bank", is returned as
// it is and blocked as that text. An error means that an entry would match
// nothing, or far too much.
func cleanDomain(typed string) (string, error) {
	s := strings.TrimSpace(typed)
	if isPlainName(s) {
		return s, nil
	}
	ending := strings.HasPrefix(s, ".") || strings.HasPrefix(s, "*.")
	if _, err := netip.ParsePrefix(s); err == nil {
		return "", fmt.Errorf("%q is a network, not a domain. Nothing was added: IP addresses are found without a rule", typed)
	}
	s = schemeRe.ReplaceAllString(s, "")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = s[strings.LastIndexByte(s, '@')+1:]
	if host, port, ok := strings.Cut(s, ":"); ok && strings.Trim(port, "0123456789") == "" {
		s = host
	}
	s = strings.Trim(s, ".")
	for strings.HasPrefix(s, "*.") {
		s = strings.TrimLeft(s[1:], ".")
	}
	if ending && s != "" && !strings.Contains(s, ".") {
		return "", fmt.Errorf("%q is an ending, not a domain. Nothing was added: it would hide the word %q everywhere", typed, s)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", fmt.Errorf("%q is an address, not a domain. Nothing was added: IP addresses are found without a rule", typed)
	}
	if s == "" || strings.ContainsAny(s, " \t*:,;<>()[]{}\"'\\|=%&") || !strings.ContainsFunc(s, unicode.IsLetter) {
		return "", fmt.Errorf("%q is not a domain, and would match nothing. Nothing was added: type it like acmebank.com, one at a time", typed)
	}
	return s, nil
}

// isPlainName reports whether s is a name with characters no domain has, and
// neither a URL nor a list of domains.
func isPlainName(s string) bool {
	if !strings.ContainsAny(s, " ,'\\&") || strings.ContainsAny(s, "/*@;") || !strings.ContainsFunc(s, unicode.IsLetter) {
		return false
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		if _, _, ok := redact.DomainRegistrablePart(part); ok {
			return false // "acmebank.com, acmebank.org"
		}
	}
	return true
}

// isShortValue reports a block value of one or two characters.
func isShortValue(value string) bool {
	return utf8.RuneCountInString(strings.TrimSpace(value)) <= 2
}

func shortValueWarning(value string) string {
	return fmt.Sprintf("%q is very short: a block entry also matches inside other words, so it would be replaced in nearly every line.", value)
}

// ruleAddRequest is one `rules block`/`rules allow` addition. A struct
// rather than a positional parameter list: the three flags are all bool
// and all optional, so a call site reading (path, value, false, false,
// false, "") said nothing at all about which false meant what, and
// transposing two of them would have compiled cleanly while quietly
// adding the wrong kind of rule.
type ruleAddRequest struct {
	Value string
	// Allow puts the entry on the allow list instead of the block list.
	Allow bool
	// Regex treats Value as a regular expression, not a literal string.
	Regex bool
	// IsDomain requests structure-preserving domain-token treatment;
	// block entries only, see rules.Entry.IsDomain.
	IsDomain bool
	Note     string
	// Label is for block entries, in small letters and checked.
	Label string
}

// addRuleValueCore is rulesAdd's actual work, taking an already-resolved
// path so the console can call it too; see showRulesCore's doc comment
// for why this split exists. The console's simplified "block"/"allow"
// commands leave every optional field zero (no flag parsing there);
// power-user cases (--regex, --domain, --label, --note) stay on the standalone CLI
// form.
func addRuleValueCore(path string, req ruleAddRequest) error {
	value, allow, isRegex, isDomain := req.Value, req.Allow, req.Regex, req.IsDomain
	name := "block"
	if allow {
		name = "allow"
	}
	if allow && isDomain {
		return fmt.Errorf("--domain is for block entries only; an allow entry on a domain already covers the hosts under it, so add it without --domain")
	}
	entry := rules.Entry{Value: value, Regex: isRegex, IsDomain: isDomain, Note: req.Note, Label: req.Label}
	probe := &rules.Config{Block: []rules.Entry{entry}}
	if allow {
		probe = &rules.Config{Allow: []rules.Entry{entry}}
	}
	if err := probe.Validate(); err != nil {
		return err
	}

	// Whole Load-inspect-modify-Save cycle under one lock; see
	// rules.WithLock's doc comment for the concurrent-writer data-loss
	// this closes. Locking only around Save would still leave the
	// conflict-check window open:
	// two concurrent adds could each Load a snapshot without the
	// other's not-yet-saved entry, both pass the conflict check, and
	// the second Save would silently discard the first's change.
	return withRulesLock(path, func(out io.Writer) error {
		cfg, err := rules.Load(path)
		if err != nil {
			return err
		}
		// Densify Categories here too, not just in toggleCategoryCore/
		// runProxy/wizard -- otherwise an engagement whose first-ever
		// command is `rules block`/`allow` gets a rules.json with a
		// populated Block/Allow list but no categories section at all
		// until some other command happens to touch the file.
		_, dropped := cfg.EnsureAllCategories(redact.AllCategoryInfo())
		warnDroppedCategories(dropped)

		sameList, oppositeList := cfg.Block, cfg.Allow
		sameName, oppositeName := "block", "allow"
		if allow {
			sameList, oppositeList = cfg.Allow, cfg.Block
			sameName, oppositeName = "allow", "block"
		}

		if req.Label != "" {
			if i := slices.IndexFunc(cfg.Block, func(e rules.Entry) bool { return rules.LabelMatches(req.Label, e) }); i >= 0 {
				return fmt.Errorf("the label %q is sent to the provider, and the block entry %q hides that word. Nothing was changed; use another label", req.Label, cfg.Block[i].Value)
			}
		}
		if i := slices.IndexFunc(sameList, func(e rules.Entry) bool { return strings.EqualFold(e.Value, value) }); i >= 0 && req.Label != "" {
			return relabel(out, path, cfg, &cfg.Block[i], req.Label)
		} else if i >= 0 {
			sayf(out, "%q is already in the %s list, nothing to do\n", value, sameName)
			return nil
		}
		if conflicting, found := rules.FindEntry(oppositeList, value); found {
			return fmt.Errorf("%q already has a%s %s entry (%s). A value can only be in one list at a time, since an Allow entry always overrides a Block entry for the same value, so having both would never mean anything. Run `redactproxy rules remove %q` first, then `rules %s %q` again if that's what you actually want",
				value, aOrAn(oppositeName), oppositeName, describeConflicting(conflicting), value, name, value)
		}
		if cat, ok := matchesKnownCategoryName(value); ok {
			sayf(out, "note: %q is also the name of a detector category (%s); if you meant to toggle that detector instead of adding a literal value, use `redactproxy rules disable %s` (or `enable`)\n", value, cat, cat)
		}

		if allow {
			cfg.Allow = append(cfg.Allow, entry)
		} else {
			cfg.Block = append(cfg.Block, entry)
		}
		if err := cfg.Save(path); err != nil {
			return err
		}
		sayf(out, "added to %s list: %q\n", name, value)
		if req.Label != "" {
			sayf(out, labelIsSent, req.Label)
		}
		sayln(out, "if redactproxy is already running for this engagement, this applies within a couple of seconds, no restart needed")
		if !allow && !isRegex && isDomain {
			printDomainBlockAdvice(out, value)
		}
		if !allow {
			printNameFormHint(out, entry, cfg.Block)
		}
		return nil
	})
}

const labelIsSent = "its placeholder shows the label %q, so the label is sent to the provider (a note is not)\n"

// relabel gives e, an entry of cfg's block list, the label.
func relabel(out io.Writer, path string, cfg *rules.Config, e *rules.Entry, label string) error {
	if e.IsDomain {
		return fmt.Errorf("%q is in the block list as a domain, which takes no label: its placeholder has the shape of a domain", e.Value)
	}
	if err := rules.CheckLabel(label, *e); err != nil {
		return err
	}
	if strings.EqualFold(e.Label, label) {
		sayf(out, "%q already has the label %q, nothing to do\n", e.Value, label)
		return nil
	}
	e.Label = label
	if err := cfg.Save(path); err != nil {
		return err
	}
	sayf(out, "%q is in the block list already; it now has the label %q\n", e.Value, label)
	sayf(out, labelIsSent, label)
	sayln(out, "if redactproxy is already running for this engagement, this applies within a couple of seconds, no restart needed")
	return nil
}

// printDomainBlockAdvice tells the operator what actually happens when a
// block-list value looks like a domain -- see rules.Compiled.ForcedDomains
// for the mechanism. A bare registrable domain ("widgetcorp-fixture.do") gets upgraded
// to a real domain token everywhere it appears (subdomain, email, URL
// included), not just the literal opaque block token this list normally
// produces. A value that parses as a domain but ISN'T bare (has "www." or
// a subdomain) doesn't get that upgrade -- warn, since that's the
// single most likely mistake here, and the fix is just re-adding the
// bare form.
func printDomainBlockAdvice(out io.Writer, value string) {
	registrable, isBare, ok := redact.DomainRegistrablePart(value)
	if ok {
		if isBare {
			sayf(out, "recognized as a domain: this will be tokenized as a structured domain value (subdomains and the real suffix stay visible to Claude) everywhere %q appears, not just this exact form.\n", value)
			return
		}
		sayf(out, "note: %q is a subdomain, not the base domain. It resolves to the base domain %q, which gets the full treatment everywhere it appears, so nothing is lost. Enter %q directly next time to skip the extra step.\n", value, registrable, registrable)
		return
	}
	if redact.LooksLikeHostname(value) {
		sayf(out, "recognized as a domain: %q isn't on any public suffix list, so it looks like an internal-only name such as an AD forest or a private naming scheme. It will still be tokenized as a structured domain value everywhere it appears, trusting that you know it's a real domain in this engagement.\n", value)
		return
	}
	sayf(out, "warning: %q doesn't look like a real domain at all; added anyway, but it will only work as an ordinary literal block value (no domain-token treatment, matches only this exact text).\n", value)
}

func rulesRemove(args []string) error {
	ef := newEngagementFlags("redactproxy rules remove")
	_, path, err := ef.parseExisting(args, true, rulesPathFor)
	if err != nil {
		return err
	}
	if ef.fs.NArg() != 1 {
		return fmt.Errorf("usage: redactproxy rules remove [--engagement NAME] [--data-dir DIR] <value>; flags must come before the value, e.g. \"rules remove --engagement foo bar\", not \"rules remove bar --engagement foo\"")
	}
	return removeRuleValueCore(path, ef.fs.Arg(0))
}

// removeRuleValueCore is rulesRemove's actual work, taking an
// already-resolved path so the console can call it too; see
// showRulesCore's doc comment for why this split exists.
func removeRuleValueCore(path, value string) error {
	// Whole Load-modify-Save cycle under one lock; see rules.WithLock's
	// doc comment for the concurrent-writer data-loss bug this closes.
	return withRulesLock(path, func(out io.Writer) error {
		cfg, err := rules.Load(path)
		if err != nil {
			return err
		}
		_, dropped := cfg.EnsureAllCategories(redact.AllCategoryInfo())
		warnDroppedCategories(dropped)

		fromBlock, fromAllow := cfg.RemoveValue(value)
		if !fromBlock && !fromAllow {
			return fmt.Errorf("no block or allow entry found for %q; run `redactproxy rules show` to see what's currently there", value)
		}
		if err := cfg.Save(path); err != nil {
			return err
		}

		switch {
		case fromBlock && fromAllow:
			sayf(out, "removed %q from both the block and allow lists\n", value)
		case fromBlock:
			sayf(out, "removed %q from the block list\n", value)
		case fromAllow:
			sayf(out, "removed %q from the allow list\n", value)
		}
		sayln(out, "if redactproxy is already running for this engagement, this applies within a couple of seconds, no restart needed")
		return nil
	})
}

// matchesKnownCategoryName reports whether value is an exact,
// case-insensitive match for any known category or subcategory name
// (bare subcategory, e.g. "pan" for "india_pii.pan"). Used to hint at
// the likely real intent behind a mistake like `rules block pan` when
// the operator meant to exempt the india_pii.pan detector, not add a
// literal (and dangerously over-broad substring) block for the word
// "pan".
func matchesKnownCategoryName(value string) (string, bool) {
	lower := strings.ToLower(value)
	for _, info := range redact.AllCategoryInfo() {
		if strings.ToLower(info.Subcategory) == lower {
			return info.Name(), true
		}
		if strings.ToLower(info.Category) == lower {
			return info.Category, true
		}
	}
	return "", false
}

func describeConflicting(e rules.Entry) string {
	if e.Note != "" {
		return e.Note
	}
	if e.Regex {
		return "added as a regex"
	}
	return "added as a literal value"
}

// aOrAn returns "n" if s starts with a vowel (so "a"+aOrAn(s)+" "+s reads
// "an allow"), or "" otherwise (so it reads "a block").
func aOrAn(s string) string {
	if len(s) == 0 {
		return ""
	}
	switch s[0] {
	case 'a', 'e', 'i', 'o', 'u':
		return "n"
	default:
		return ""
	}
}
