// Command redactproxy runs the local HTTP proxy that sits between Claude
// Code and the real Anthropic API, tokenizing real PII out of every
// outbound request and detokenizing it back into every inbound response.
//
// Usage:
//
//	redactproxy --engagement xyz-example-corp
//	ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
//
// Subcommands (see wizard.go / rules_cmd.go / tokens_cmd.go / memory_cmd.go):
//
//	redactproxy wizard --engagement xyz-example-corp
//	redactproxy rules show|validate|enable|disable|block|allow|remove --engagement xyz-example-corp
//	redactproxy tokens show|remove --engagement xyz-example-corp
//	redactproxy memory [--write <path>]
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/debuglog"
	"github.com/CSPF-Founder/redactproxy/internal/proxyserver"
	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
	"github.com/CSPF-Founder/redactproxy/internal/tokenstore"
)

// rulesReloadInterval is how often the running proxy polls rules.json
// for changes. A config file changes at human-editing/CLI speed, not a
// latency-sensitive hot path, so this stays a simple poll; see
// rules.Watcher's doc comment for why that beats a filesystem-event
// dependency here.
const rulesReloadInterval = 2 * time.Second

// defaultListenAddr is the proxy's default --listen value, shared with
// wizard.go so its own --listen flag default (and the "is this actually
// customized" check in its printed next-steps instructions) can never
// silently drift out of sync with runProxy's own default.
const defaultListenAddr = "127.0.0.1:8787"

// version is stamped in at link time by the release workflow
// (-ldflags "-X main.version=v1.2.3"). It is deliberately left empty for
// an ordinary build rather than defaulting to a hardcoded string: for a
// binary produced by `go install ...@v1.2.3`, which never passes
// ldflags, the module version Go records in the build info is the real
// answer, and a baked-in placeholder would outrank and hide it.
var version string

// versionString reports the release this binary was built from, falling
// back through the three ways that can be known: a linker stamp, then
// Go's own recorded module version ("v1.2.3" for `go install ...@v1.2.3`,
// "(devel)" for a build from a clone), then an honest "unknown".
func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "unknown"
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "redactproxy:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "wizard":
			return runWizard(args[1:])
		case "rules":
			return runRules(args[1:])
		case "tokens":
			return runTokens(args[1:])
		case "memory":
			return runMemory(args[1:])
		case "check":
			return runCheck(args[1:])
		case "version", "-version", "--version":
			// Handled here rather than as a runProxy flag so that it
			// answers identically whether it's typed as a subcommand or a
			// flag, and so it never depends on an engagement being
			// resolvable: "which build am I running" has to be answerable
			// from any directory, including in a bug report from someone
			// whose engagement setup is the thing that's broken.
			fmt.Println("redactproxy", versionString())
			return nil
		case "-h", "-help", "--help", "help":
			printTopLevelUsage()
			fmt.Println()
			// Falls through to the proxy's own flag parser so the actual
			// flag list (--debug-level, --listen, --max-concurrent, etc.)
			// still prints below the overview. Go's flag package handles
			// -h itself (prints defaults, os.Exit(0)) rather than this
			// returning before ever showing them, which would leave "-h"
			// showing an overview that told you to run "redactproxy -h"
			// for the flags, the exact command that got you the
			// overview, never the flags themselves.
			return runProxy([]string{"-h"})
		default:
			// A bare word (no leading "-") that isn't one of the known
			// subcommands above is almost always a typo ("rulez" for
			// "rules", "wizrd" for "wizard") rather than an intentional
			// proxy flag; proxy flags all start with "-". Catching this
			// here avoids silently falling through to runProxy with
			// defaults, which in a folder with an existing engagement
			// marker looks like a normal successful start.
			if !strings.HasPrefix(args[0], "-") {
				return fmt.Errorf("unknown subcommand %q (want wizard, rules, tokens, memory, check, or a proxy flag, which starts with a dash; run 'redactproxy -h' for usage)", args[0])
			}
		}
	}
	return runProxy(args)
}

func printTopLevelUsage() {
	fmt.Println(`redactproxy: local redaction proxy between a coding agent (Claude Code, OpenCode, or
another agent on the Anthropic Messages or OpenAI Chat Completions API) and its provider
(Claude/Anthropic by default; z.ai or another provider if configured; see 'redactproxy wizard').

Usage:
  redactproxy [flags]              start the proxy (flags listed below)
  redactproxy wizard [flags]       interactively set up an engagement (company names/domains,
                                    media settings, provider, the agent's settings and
                                    placeholder note); start here
  redactproxy rules <subcommand>   show|validate|enable|disable|block|allow|remove, and
                                    attachments|images|video|audio allow|block
  redactproxy tokens <subcommand>  show|remove against an engagement's already-minted token store
  redactproxy memory [--write|--update P]  print, add or update the placeholder note for CLAUDE.md or AGENTS.md
  redactproxy check [file]         show a file or stdin as the provider would see it
  redactproxy version              print the build this binary was made from

Run any of the above with -h for its own flags, e.g. 'redactproxy wizard -h'.

Typical first run in a new engagement folder:
  redactproxy wizard --engagement eng-2026-014
  redactproxy
  claude  or  opencode   (in another shell, in the same folder; the wizard configured it)

You only need to pass --engagement explicitly once per folder. It's remembered
in a local .redactproxy-engagement marker, so later commands run from the same
folder (proxy, wizard, rules) don't have to repeat it.`)
}

// flagDeclLine matches the "  -name" line flag.PrintDefaults writes to
// introduce each flag. Wrapped description lines are indented with four
// spaces and a tab, so this can only ever match a declaration, never
// usage text that happens to begin with a dash.
var flagDeclLine = regexp.MustCompile(`(?m)^  -`)

// setUsage makes fs print its flags as long options ("--name") instead
// of the flag package's own "-name". Parsing is untouched: the flag
// package accepts one or two dashes interchangeably, so this only picks
// which of the two equivalent forms operators are shown, keeping help
// output, error messages, and the README saying the same thing. etcd
// does the same over the same stdlib parser.
//
// The layout is produced by PrintDefaults and then rewritten, rather
// than reimplemented here, so type names, default-value quoting, and
// the rule for omitting zero defaults stay exactly what the flag package
// does, including for flag types this program doesn't use yet.
func setUsage(fs *flag.FlagSet) {
	fs.Usage = func() {
		out := fs.Output()
		var buf bytes.Buffer
		fs.SetOutput(&buf)
		fs.PrintDefaults()
		fs.SetOutput(out)

		// Usage output goes to the same sink flag already writes its own
		// errors to; if that write fails there is nowhere left to report it.
		_, _ = fmt.Fprintf(out, "Usage of %s:\n", fs.Name())
		_, _ = fmt.Fprint(out, flagDeclLine.ReplaceAllString(buf.String(), "  --"))
	}
}

func runProxy(args []string) error {
	ignoreBackgroundTerminalWrite()
	fs := flag.NewFlagSet("redactproxy", flag.ExitOnError)
	setUsage(fs)
	var (
		listen         = fs.String("listen", defaultListenAddr, "address to listen on (loopback only unless --allow-non-loopback is also given)")
		allowNonLoop   = fs.Bool("allow-non-loopback", false, "allow --listen on a non-loopback address (a LAN IP, 0.0.0.0, the bare \":8787\" shorthand). The proxy has no authentication: anyone who can reach the port can use it and get this engagement's REAL values back in responses. Logs a warning at startup. Only for a network you fully control")
		allowHost      = fs.String("allow-host", "", "comma-separated DNS names clients may use to reach this proxy, e.g. buildbox.lan. Requests addressed to localhost or to any IP address are always accepted; any other Host is refused as a possible browser DNS-rebinding attack, whatever --listen is. Needed only when a client reaches the proxy by such a name, usually another machine with --allow-non-loopback")
		extendedIPv4   = fs.Bool("extended-ipv4-pool", false, "allow fake IPv4 networks from 240.0.0.0/8 (part of the reserved class E space) once the default pool is used up. By default each distinct real /24 gets a placeholder from 198.18.0.0/15, which holds 512; after that a request naming a new network is blocked. With this flag placeholders continue as 240.x.x.x, for 65,536 more networks. Placeholders already issued keep working either way")
		allowSystem    = fs.Bool("allow-unscanned-system", false, "send a Messages request whose system prompt holds something this proxy would redact. The proxy never changes that field, so by default such a request is blocked, unless it comes from Claude Code, which only gets a warning. OpenCode puts the folder path and AGENTS.md there")
		engagementFlag = fs.String("engagement", "", "engagement name; each engagement gets its own persistent token store. Remembered per-folder after the first explicit use (see .redactproxy-engagement), so you don't have to repeat it on every run from the same folder.")
		dataDir        = fs.String("data-dir", "", "base directory for engagement data (default: $HOME/.redactproxy)")
		upstream       = fs.String("upstream", "", "the real API base URL to proxy to (default: https://api.anthropic.com, or whatever 'redactproxy wizard' saved for this engagement in upstream.txt under its data dir)")
		maxBodyMB      = fs.Int64("max-body-mb", proxyserver.DefaultMaxBodyBytes>>20, "maximum request/response body size this proxy will buffer, in MiB (0 uses the default)")
		maxConcurrent  = fs.Int("max-concurrent", proxyserver.DefaultMaxConcurrent, "maximum number of requests actively buffering a body at once; more get a 503 until one finishes (0 uses the default)")
		disable        = fs.String("disable", "", "comma-separated detector categories/subcategories to disable for this run only, e.g. cloud.aws,network.mac; merged with rules.json's own disabled list, not a replacement for it, and kept across rule reloads. An unknown name stops startup. For a persisted change, use 'redactproxy rules disable <category>' instead")
		debugLevelStr  = fs.String("debug-level", "off", "debug logging verbosity: off, new (first-seen real values), replacements (every substitution), or full (entire request/response bodies, real and tokenized). Every level above 'off' writes REAL client values to debug.log in plain text. Levels are cumulative: each one includes everything the level before it logs.")
		debugLogMaxMB  = fs.Int64("debug-log-max-mb", debuglog.DefaultMaxLogBytes>>20, "size, in MiB, at which debug.log is gzip-archived as a timestamp-named part (e.g. debug.log.<when>.gz) and a fresh debug.log is started; 'full' level especially can grow large fast, since every logged request body is the whole conversation history so far (0 uses the default)")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Anything left over here is never a proxy flag or value this command
	// takes (starting the proxy has no positional arguments at all), so
	// it's almost always a subcommand typed in the wrong place: Go's flag
	// package stops parsing flags at the first non-flag argument, so
	// "redactproxy --engagement foo rules show" parses "--engagement foo" as
	// flags and leaves "rules show" as unconsumed positional arguments
	// here rather than ever reaching run()'s own subcommand dispatch.
	// Silently ignoring them (the flag package's own default behavior)
	// would mean that exact typo starts a live, listening proxy instead
	// of running the read-only command the operator actually meant.
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument(s) %v; subcommands must come before flags, e.g. \"redactproxy rules show --engagement foo\", not \"redactproxy --engagement foo rules show\"", fs.Args())
	}

	// Both size flags are validated here, before anything is opened or
	// bound, rather than at their point of use: they're pure input
	// checks, and one of them (--debug-log-max-mb) is otherwise consumed
	// while creating a file.
	if err := checkMiBFlag("--max-body-mb", *maxBodyMB, proxyserver.DefaultMaxBodyBytes>>20); err != nil {
		return err
	}
	if err := checkMiBFlag("--debug-log-max-mb", *debugLogMaxMB, debuglog.DefaultMaxLogBytes>>20); err != nil {
		return err
	}
	if *maxConcurrent < 0 {
		return fmt.Errorf("--max-concurrent must not be negative, got %d; 0 uses the default of %d", *maxConcurrent, proxyserver.DefaultMaxConcurrent)
	}

	// The folder's marker is written only once the proxy is listening
	// (see below): a start that fails (a refused --listen, the engagement
	// already running) must not switch the folder to another engagement.
	engagement, err := resolveEngagementFor(*engagementFlag, false)
	if err != nil {
		return err
	}

	logWriter := io.Writer(os.Stderr)
	if stderrIsTerminal() {
		logWriter = coloredWarnWriter{w: os.Stderr}
	}
	logger := slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Checked before anything is created on disk, so a refused address
	// leaves no new engagement behind.
	exposed, err := checkListenAddr(*listen, *allowNonLoop)
	if err != nil {
		return err
	}
	if exposed {
		logger.Warn(nonLoopbackWarning, "listen", *listen)
	}

	debugLevel, err := debuglog.ParseLevel(*debugLevelStr)
	if err != nil {
		return err
	}

	engagementPath, err := engagementDir(*dataDir, engagement)
	if err != nil {
		return err
	}
	dbPath := filepath.Join(engagementPath, "tokens.db")
	rulesPath := filepath.Join(engagementPath, "rules.json")
	debugLogPath := filepath.Join(engagementPath, "debug.log")
	upstreamPath := filepath.Join(engagementPath, "upstream.txt")

	// --upstream left unset (the common case) falls back to this
	// engagement's own persisted choice (see upstreamPathFor's doc
	// comment) before falling back further to the real Anthropic API.
	// An explicit --upstream always wins outright, matching --disable's
	// same "CLI flag is a this-run-only override" convention.
	upstreamFromFile := false
	if *upstream == "" {
		if persisted, ok, err := readPersistedUpstream(upstreamPath); err != nil {
			return err
		} else if ok {
			*upstream = persisted
			upstreamFromFile = true
		} else {
			*upstream = "https://api.anthropic.com"
		}
	}

	// debug.log contains REAL client values once debug logging is on
	// (see internal/debuglog's doc comment for why that's a deliberate
	// choice, not an oversight): warn loudly, don't silently proceed,
	// if it would end up somewhere a Claude Code session running
	// through this proxy could stumble onto it by just browsing its own
	// working directory.
	if debugLevel != debuglog.Off {
		if cwd, cwdErr := os.Getwd(); cwdErr == nil {
			if insideFolder(cwd, engagementPath) {
				logger.Warn("debug.log will contain real, sensitive values, and --data-dir resolves inside the current working directory. If a coding agent runs from here, it may be able to read this file",
					"debug_log", debugLogPath, "cwd", cwd)
			}
		}
	}

	var debugLogger *debuglog.Logger
	if debugLevel != debuglog.Off {
		debugWriter, err := debuglog.NewRotatingWriter(debugLogPath, *debugLogMaxMB<<20)
		if err != nil {
			return fmt.Errorf("open debug log at %s: %w", debugLogPath, err)
		}
		// Logged rather than returned: a debug sink that fails to flush at
		// shutdown means some diagnostics were lost, which is worth telling
		// the operator about but is not a reason to fail a proxy run that
		// otherwise served every request correctly.
		defer func() {
			if err := debugWriter.Close(); err != nil {
				logger.Error("closing debug log failed; the tail of it may be incomplete", "path", debugLogPath, "err", err)
			}
		}()
		debugLogger = debuglog.New(debugLevel, debugWriter)
		logger.Info("debug logging enabled, containing real, sensitive values", "level", *debugLevelStr, "path", debugLogPath, "rotate_at_mb", *debugLogMaxMB)
	}

	store, err := tokenstore.Open(dbPath)
	if err != nil {
		if tokenstore.IsLockTimeout(err) {
			return fmt.Errorf("open token store: another redactproxy process is already running for this engagement, and only one process can hold tokens.db open at a time: %w", err)
		}
		return fmt.Errorf("open token store at %s: %w", dbPath, err)
	}
	// Every mapping is committed by its own bbolt transaction as it is
	// minted (see the store's crash-consistency guarantee), so a failure
	// here cannot lose a token that was already handed to the model. It
	// still gets logged: an error releasing tokens.db is the one signal an
	// operator gets that something is wrong with the engagement's storage.
	defer func() {
		if err := store.Close(); err != nil {
			logger.Error("closing the token store failed", "path", dbPath, "err", err)
		}
	}()
	store.SetExtendedIPv4Pool(*extendedIPv4)

	upstreamURL, err := url.Parse(*upstream)
	if err != nil {
		return fmt.Errorf("parse --upstream: %w", err)
	}
	if upstreamURL.Scheme == "" || upstreamURL.Host == "" {
		return fmt.Errorf("--upstream must be an absolute URL, got %q", *upstream)
	}
	// Caught here, at startup, rather than left to surface as a generic
	// "request to provider failed" the first time a real request tries to
	// go out: http.Transport has no support for any other scheme, so a
	// typo'd or copy-pasted-wrong one (ftp://, ws://, a misspelled
	// "htps://") would otherwise start the proxy successfully and only
	// fail once Claude Code actually sends something through it.
	if upstreamURL.Scheme != "http" && upstreamURL.Scheme != "https" {
		return fmt.Errorf("--upstream must use http or https, got scheme %q in %q", upstreamURL.Scheme, *upstream)
	}
	if err := checkUpstreamPlaceholder(upstreamURL, upstreamFromFile, upstreamPath); err != nil {
		return err
	}

	// CLI --disable entries are a one-off addition on top of whatever
	// rules.json already has, not a replacement for it, so a quick
	// "--disable cloud.aws" for this one run doesn't require editing (or
	// clobbering) the persisted file.
	var cliDisabled []string
	if *disable != "" {
		for s := range strings.SplitSeq(*disable, ",") {
			if s = strings.TrimSpace(s); s != "" {
				if !knownCategoryName(s) {
					return fmt.Errorf("--disable: %q is not a known category or category.subcategory; run `redactproxy rules show` for the list", s)
				}
				cliDisabled = append(cliDisabled, s)
			}
		}
	}

	// Load, EnsureAllCategories, and the possible Save all happen under
	// one lock (see rules.WithLock's doc comment); this can race
	// against a concurrently-run `rules` command touching the same
	// file just like any other Load-modify-Save cycle, so it gets the
	// same protection.
	var fileCfg *rules.Config
	if err := rules.WithLock(rulesPath, func() error {
		var loadErr error
		fileCfg, loadErr = rules.Load(rulesPath)
		if loadErr != nil {
			return fmt.Errorf("load %s: %w", rulesPath, loadErr)
		}
		// Make rules.json self-documenting the first time the proxy
		// ever touches an engagement: every known category listed with
		// its enabled state, description, and (for the allowlist.*
		// exceptions) a warning, so someone opening the file by hand
		// can see and edit it directly, not just via `rules`
		// subcommands. Only re-saves when something actually changed
		// (a category added/removed, or its description text updated
		// by a newer binary), so a plain restart with nothing new
		// doesn't rewrite the file every time.
		changed, dropped := fileCfg.EnsureAllCategories(redact.AllCategoryInfo())
		warnDroppedCategories(dropped)
		if changed {
			if err := fileCfg.Save(rulesPath); err != nil {
				return fmt.Errorf("save %s: %w", rulesPath, err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	effective := mergeCLIDisabled(fileCfg, cliDisabled)
	compiled, err := effective.Compile()
	if err != nil {
		return fmt.Errorf("%s is invalid: %w. Fix it or remove the bad entry before starting (run `redactproxy rules validate --engagement %s` to check without starting the proxy)", rulesPath, err, engagement)
	}

	engine := redact.New(store, buildDetectors(compiled)...)
	engine.SetAllowPatterns(effectiveAllowPatterns(compiled))
	engine.SetDebugLogger(debugLogger)
	engine.SetLogger(logger)
	logRulesState(logger, "loaded", nil, compiled)

	if cwd, err := os.Getwd(); err == nil {
		warnIfCWDMayLeak(cwd, compiled, cwdLeakLogger(logger, *listen))
	}

	proxy := proxyserver.New(proxyserver.Config{
		Upstream:      upstreamURL,
		Engine:        engine,
		MaxBodyBytes:  *maxBodyMB << 20,
		MaxConcurrent: *maxConcurrent,
		Logger:        logger,
		DebugLogger:   debugLogger,
		AllowedHosts:  splitHostList(*allowHost),

		AllowUnscannedSystem: *allowSystem,
	})
	proxy.SetBlockAttachments(compiled.BlockAttachments)
	proxy.SetBlockImages(compiled.BlockImages)
	proxy.SetBlockVideo(compiled.BlockVideo)
	proxy.SetBlockAudio(compiled.BlockAudio)

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           proxy,
		ReadHeaderTimeout: 30 * time.Second,
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listen, err)
	}
	if *engagementFlag != "" {
		_ = rememberEngagement(engagement)
	}

	// Watch rules.json for changes (edits, `rules block`/`allow`,
	// the wizard, or a hand edit) and apply them live, no restart. CLI
	// --disable entries from this invocation are re-merged on every
	// reload too, so they stay in effect for the life of this process
	// even after a file edit.
	prevCompiled := compiled
	watcher := rules.NewWatcher(rulesPath, rulesReloadInterval, func(cfg *rules.Config) {
		merged := mergeCLIDisabled(cfg, cliDisabled)
		newCompiled, err := merged.Compile()
		if err != nil {
			logger.Error("rules.json reload failed; keeping previous rules active", "path", rulesPath, "error", err)
			return
		}
		engine.SetDetectors(buildDetectors(newCompiled))
		engine.SetAllowPatterns(effectiveAllowPatterns(newCompiled))
		proxy.SetBlockAttachments(newCompiled.BlockAttachments)
		proxy.SetBlockImages(newCompiled.BlockImages)
		proxy.SetBlockVideo(newCompiled.BlockVideo)
		proxy.SetBlockAudio(newCompiled.BlockAudio)
		logRulesState(logger, "reloaded", prevCompiled, newCompiled)
		prevCompiled = newCompiled

		// Re-check on every reload too, not just at startup: a newly
		// added block entry (e.g. a customer name added mid-engagement)
		// can start matching a cwd that didn't match before.
		if cwd, err := os.Getwd(); err == nil {
			warnIfCWDMayLeak(cwd, newCompiled, cwdLeakLogger(logger, *listen))
		}
	}, func(err error) {
		logger.Error("rules.json could not be read again; the previous rules stay active", "error", err)
	})
	watcher.Start()
	defer watcher.Stop()

	logger.Info("redactproxy listening",
		"addr", ln.Addr().String(),
		"engagement", engagement,
		"token_store", dbPath,
		"rules_file", rulesPath,
		"upstream", upstreamURL.String(),
	)
	fmt.Fprintln(os.Stderr)
	if exposed {
		// Repeated here because the startup log line above scrolls away;
		// this block is what an operator actually reads.
		fmt.Fprintf(os.Stderr, "WARNING: listening on %s, which is reachable from the network (--allow-non-loopback).\n", ln.Addr().String())
		fmt.Fprintln(os.Stderr, "Anyone who can reach this port can use the proxy and read this engagement's real")
		fmt.Fprintln(os.Stderr, "values back out of it. Firewall the port, and stop the proxy when you are done.")
		fmt.Fprintln(os.Stderr)
	}
	claudeConfigured := projectAlreadyConfiguredFor(ln.Addr().String())
	openCodeConfigured := projectOpenCodeConfiguredFor(ln.Addr().String())
	if claudeConfigured {
		fmt.Fprintln(os.Stderr, "redactproxy is running. This folder's Claude Code is already configured to use it")
		fmt.Fprintln(os.Stderr, "(.claude/settings.local.json), so just run `claude` here, no export needed.")
	}
	if openCodeConfigured {
		if !claudeConfigured {
			fmt.Fprint(os.Stderr, "redactproxy is running. ")
		}
		fmt.Fprintln(os.Stderr, "This folder's OpenCode is configured to use it (opencode.json), so just run `opencode` here.")
	}
	// A folder the wizard set up for an agent it does not configure
	// (OpenCode on a non-z.ai provider, or another agent) has only the
	// AGENTS.md note: no Claude Code instructions or warning there.
	otherAgentFolder := !claudeConfigured && !openCodeConfigured &&
		projectHasMemoryNoteIn("AGENTS.md") && !projectHasClaudeMemoryNote()
	_, openCodeProblems := projectOpenCodeConfig()
	switch {
	case len(openCodeProblems) > 0 && !claudeConfigured:
		// An OpenCode folder whose config this cannot read: not a Claude
		// Code folder to give Claude Code instructions for.
		fmt.Fprintln(os.Stderr, "redactproxy is running.")
	case otherAgentFolder:
		fmt.Fprintf(os.Stderr, "redactproxy is running. Point your agent's base URL at http://%s (with the\n", ln.Addr().String())
		fmt.Fprintln(os.Stderr, "API path the wizard printed), then start it here.")
	case !claudeConfigured && !openCodeConfigured:
		fmt.Fprintf(os.Stderr, "redactproxy is running. In another shell, run:\n\n  export ANTHROPIC_BASE_URL=http://%s%s\n  claude\n\n", ln.Addr().String(), claudeBasePathFor(upstreamURL.String()))
		fmt.Fprintln(os.Stderr, "(or run `redactproxy wizard` to set this up automatically next time)")
	}
	if !projectHasClaudeMemoryNote() && !projectHasMemoryNoteIn("AGENTS.md") {
		fmt.Fprintln(os.Stderr, "Tip: the model sees placeholder values (tokens) instead of real ones. Run")
		fmt.Fprintln(os.Stderr, "`redactproxy memory` for a suggested CLAUDE.md or AGENTS.md note explaining what they mean.")
	}
	if missing := missingSecuritySettings(); len(missing) > 0 && (claudeConfigured || (!openCodeConfigured && !otherAgentFolder && len(openCodeProblems) == 0)) {
		fmt.Fprintln(os.Stderr, "WARNING: this folder's Claude Code isn't fully hardened against channels that")
		fmt.Fprintln(os.Stderr, "bypass this proxy entirely. The Artifact tool, for example, publishes straight")
		fmt.Fprintln(os.Stderr, "to claude.ai, completely unredacted. Run `redactproxy wizard` here to fix that")
		fmt.Fprintln(os.Stderr, "automatically, or add the following to .claude/settings.local.json by hand:")
		for _, m := range missing {
			fmt.Fprintf(os.Stderr, "  - %s\n", m)
		}
	}
	if len(openCodeProblems) > 0 {
		fmt.Fprintf(os.Stderr, "WARNING: could not read this folder's OpenCode config: %s.\n", strings.Join(openCodeProblems, "; "))
		fmt.Fprintln(os.Stderr, "Whether OpenCode uses this proxy, and its lockdown (sharing off, only providers")
		fmt.Fprintln(os.Stderr, "through this proxy), were not checked. Fix the file, or run `redactproxy wizard`.")
	}
	if openCodeConfigured {
		missing, webSearch := openCodeLockdownGaps(ln.Addr().String())
		if len(missing) > 0 {
			fmt.Fprintln(os.Stderr, "WARNING: this folder's OpenCode can send data around this proxy. Run")
			fmt.Fprintln(os.Stderr, "`redactproxy wizard` here to fix that, or set in opencode.json by hand:")
			for _, m := range missing {
				fmt.Fprintf(os.Stderr, "  - %s\n", m)
			}
		}
		if webSearch {
			fmt.Fprintln(os.Stderr, "NOTE: OpenCode's web search is on in this folder. It sends search text, with")
			fmt.Fprintln(os.Stderr, "real, sensitive values, straight to a search service, not through this proxy.")
		}
		if ids := openCodeMessagesProviders(ln.Addr().String()); len(ids) > 0 {
			fmt.Fprintf(os.Stderr, "WARNING: this folder's OpenCode uses the Anthropic Messages API (%s). Its\n", strings.Join(ids, ", "))
			fmt.Fprintln(os.Stderr, "system prompt, with the working directory and the whole AGENTS.md, is not redacted;")
			if *allowSystem {
				fmt.Fprintln(os.Stderr, "with --allow-unscanned-system it is sent whatever it holds.")
			} else {
				fmt.Fprintln(os.Stderr, "a request with sensitive data in it is blocked.")
			}
			if slices.Equal(ids, []string{openCodeAnthropicProvider}) {
				// Claude has no Chat Completions API to switch to.
				fmt.Fprintln(os.Stderr, "Keep company names out of AGENTS.md and the folder path.")
			} else {
				fmt.Fprintln(os.Stderr, "To have it redacted, run `redactproxy wizard` here and choose Chat Completions.")
			}
		}
	}
	fmt.Fprintln(os.Stderr)

	// Started last, after every other startup print: its "type here"
	// hint is meant to read as the final, standing cue that the proxy
	// is ready and listening, not a line buried in the middle of
	// one-time startup noise above it.
	startConsole(store, engagement, dbPath, rulesPath)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpServer.Serve(ln)
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("http server: %w", err)
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				// A request still open after the wait, such as one on a
				// connection a network change left hanging, is cut off.
				_ = httpServer.Close()
				logger.Info("stopped; requests still open after 10s were cut off")
				return nil
			}
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return nil
	}
}

// engagementFlags is the --engagement/--data-dir pair every `rules` and
// `tokens` subcommand takes, together with the resolution both of them
// then do identically. Factored out because six subcommands each
// repeated the same four steps (declare both flags with the same help
// text, parse, resolve the engagement, build a path under it), and a
// divergence in any one of them, a help string that drifted, a
// resolution step done in the wrong order, is exactly the kind of thing
// that only shows up as a confusing error message months later.
type engagementFlags struct {
	fs         *flag.FlagSet
	engagement *string
	dataDir    *string
}

// newEngagementFlags registers the shared flags on a new FlagSet named
// for the subcommand (e.g. "redactproxy rules show"). Callers add their
// own flags to fs before calling parse.
func newEngagementFlags(command string) *engagementFlags {
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	setUsage(fs)
	return &engagementFlags{
		fs:         fs,
		engagement: fs.String("engagement", "", "engagement name (remembered per-folder; see .redactproxy-engagement)"),
		dataDir:    fs.String("data-dir", "", "base directory for engagement data (default: $HOME/.redactproxy)"),
	}
}

// parse parses args and resolves the engagement this command targets.
// fileFor turns the resolved engagement into the file the subcommand
// operates on (rulesPathFor or tokensDBPathFor).
func (e *engagementFlags) parse(args []string, fileFor func(dataDir, engagement string) (string, error)) (engagement, path string, err error) {
	if err := e.fs.Parse(args); err != nil {
		return "", "", err
	}
	engagement, err = resolveEngagement(*e.engagement)
	if err != nil {
		return "", "", err
	}
	path, err = fileFor(*e.dataDir, engagement)
	if err != nil {
		return "", "", err
	}
	return engagement, path, nil
}

// parseExisting is parse for a command that needs an engagement to be there:
// one that shows or removes something. A mistyped name is reported, not
// created, and remember false leaves the folder's marker alone.
func (e *engagementFlags) parseExisting(args []string, remember bool, fileFor func(dataDir, engagement string) (string, error)) (engagement, path string, err error) {
	if err := e.fs.Parse(args); err != nil {
		return "", "", err
	}
	if !remember && e.fs.NArg() > 0 {
		// Go stops reading options at the first other word, so what comes
		// after it would be left out without a word.
		return "", "", fmt.Errorf("%s takes no %q; give only options", e.fs.Name(), e.fs.Arg(0))
	}
	engagement, err = resolveEngagementFor(*e.engagement, false)
	if err != nil {
		return "", "", err
	}
	if err := mustExist(*e.dataDir, engagement); err != nil {
		return "", "", err
	}
	path, err = fileFor(*e.dataDir, engagement)
	if err != nil {
		return "", "", err
	}
	if remember && *e.engagement != "" {
		_ = rememberEngagement(engagement)
	}
	return engagement, path, nil
}

// mustExist returns an error that names the engagements there are if name is
// none of them.
func mustExist(dataDir, name string) error {
	known, err := listExistingEngagements(dataDir)
	if err != nil {
		return err
	}
	if slices.Contains(known, name) {
		return nil
	}
	if len(known) == 0 {
		return fmt.Errorf("no engagement %q, and there are no others yet; run `redactproxy wizard` to set one up", name)
	}
	return fmt.Errorf("no engagement %q; existing: %s", name, strings.Join(known, ", "))
}

// engagementMarkerFile is the per-working-directory marker that lets
// redactproxy/wizard/rules "remember" which engagement this folder is
// for, so --engagement doesn't need to be retyped on every invocation
// once it's been given explicitly once (via wizard or a direct
// --engagement flag), while there is still never a shared default name
// two different clients' folders could silently collide on. See
// resolveEngagement.
const engagementMarkerFile = ".redactproxy-engagement"

// engagementFromMarker reads the per-folder marker without falling back
// to anything else. ok is false when there's simply no marker yet, not
// an error.
func engagementFromMarker() (name string, ok bool, err error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", false, fmt.Errorf("get working directory: %w", err)
	}
	data, err := os.ReadFile(filepath.Join(cwd, engagementMarkerFile))
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read %s: %w", engagementMarkerFile, err)
	}
	name = strings.TrimSpace(string(data))
	return name, name != "", nil
}

// rememberEngagement writes (or updates) the current working directory's
// marker file. Best-effort: a failure here must never block actually
// running, so callers ignore the error.
func rememberEngagement(name string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	path := filepath.Join(cwd, engagementMarkerFile)
	// The marker lives in whatever folder the operator happens to be in,
	// which may be a repository somebody else prepared. os.WriteFile
	// follows a symlink and truncates its target, so a marker planted as
	// a link would turn a read-only command such as `rules show
	// --engagement x` into an overwrite of any file the operator can
	// write. Only a regular file, or nothing, is ever written over.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s exists and is not a regular file; refusing to write through it", path)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.WriteFile(path, []byte(name+"\n"), 0o600)
}

// resolveEngagement returns the engagement name to use for a
// non-interactive command (the proxy itself, `rules` subcommands):
// explicit if given (remembered to the marker for next time), otherwise
// whatever the marker already says. Returns an error if neither source
// has a name; there is deliberately no fallback default two unrelated
// engagements could collide on by accident. (The wizard, being
// interactive, additionally offers a picker over existing engagements
// when neither of these has an answer; see promptForEngagement in
// wizard.go, rather than just erroring like this does.)
func resolveEngagement(explicit string) (string, error) {
	return resolveEngagementFor(explicit, true)
}

// resolveEngagementFor is resolveEngagement; remember false leaves an
// explicit name out of the folder's marker, for a caller that writes it
// itself once it has succeeded.
func resolveEngagementFor(explicit string, remember bool) (string, error) {
	if explicit != "" {
		// Validate before remembering, not after: engagementDir would
		// catch an invalid name too, but only once something actually
		// tries to build a path from it, and by then rememberEngagement
		// below would already have written the bad value to this
		// folder's marker, breaking every subsequent command run here
		// (with no explicit --engagement) until someone notices and fixes
		// it by hand.
		if !validEngagementNameRe.MatchString(explicit) {
			return "", fmt.Errorf("invalid engagement name %q; must be 1-64 characters, letters/digits/underscore/hyphen only (no \".\", \"/\", or \"\\\")", explicit)
		}
		if remember {
			_ = rememberEngagement(explicit)
		}
		return explicit, nil
	}
	name, ok, err := engagementFromMarker()
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("no --engagement given, and no %s marker found in this folder; pass --engagement explicitly once (it's remembered here for next time), or run `redactproxy wizard` to set one up interactively", engagementMarkerFile)
	}
	return name, nil
}

// listExistingEngagements returns the names of engagements already known
// under dataDir (or its default), sorted. An empty (not missing) slice
// just means none exist yet, not an error.
func listExistingEngagements(dataDir string) ([]string, error) {
	base := dataDir
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("determine home directory: %w", err)
		}
		base = filepath.Join(home, ".redactproxy")
	}
	entries, err := os.ReadDir(filepath.Join(base, "engagements"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// mergeCLIDisabled returns a copy of cfg with cliDisabled entries added
// to its Categories map (Enabled: false), and never mutates cfg itself,
// since cfg may be the value about to be persisted or re-used
// elsewhere. This copy is only ever fed into Compile(), never Save()'d
// or EnsureAllCategories'd, so a bare category name here (e.g.
// "cloud", no subcategory) is stored as-is rather than expanded to
// every "cloud.*" leaf; Compile()/FilterDetectors' existing
// disabled[c.Category] fallback check already treats a bare-category
// key as covering every subcategory under it.
func mergeCLIDisabled(cfg *rules.Config, cliDisabled []string) *rules.Config {
	if len(cliDisabled) == 0 {
		return cfg
	}
	merged := *cfg
	merged.Categories = make(map[string]rules.CategoryState, len(cfg.Categories)+len(cliDisabled))
	for k, v := range cfg.Categories {
		merged.Categories[k] = v
	}
	for _, name := range cliDisabled {
		state := merged.Categories[name]
		state.Enabled = false
		merged.Categories[name] = state
	}
	return &merged
}

// buildDetectors turns a compiled ruleset into the actual detector list
// an Engine should use: every built-in detector not disabled by
// category/subcategory (with the domain detector forced to recognize
// compiled.ForcedDomains even where it would otherwise skip a bare
// mention; see Compiled.ForcedDomains's doc comment), plus a block
// detector for any remaining custom entries.
func buildDetectors(compiled *rules.Compiled) []redact.Detector {
	dets := redact.FilterDetectors(redact.DefaultCategorizedDetectorsWithForcedDomains(compiled.ForcedDomains), compiled.Disabled)
	if len(compiled.Block) > 0 {
		dets = append(dets, redact.NewLabelledBlockDetector(compiled.Block, compiled.BlockLabels))
	}
	if len(compiled.ForcedDomains) > 0 {
		dets = append(dets, redact.NewDomainBackstop(compiled.ForcedDomains))
	}
	return dets
}

// warnIfCWDMayLeak checks whether cwd's full path matches any compiled
// Block pattern, and reports each match via warn if so.
//
// Why this check exists at all: Claude Code puts a project-memory
// directory name built from its working directory (e.g.
// "-home-user-engagements-xyz-example/memory/") into the Messages API
// "system" field on every request, and OpenCode on the Messages API puts
// the path itself there. This proxy checks but never
// rewrites "system" (see jsonwalk's collectPaths doc comment: real operator
// content lives in "messages", and blanket-scanning Anthropic's own
// tool-description boilerplate there does more harm than good). That
// means an engagement folder named after the client leaks that name to
// the upstream API on every single request, completely bypassing every
// block/allow rule, no matter how thorough the rest of rules.json is;
// for Claude Code the check only warns. A rule-list match
// alone can't fix this (there's nothing to tokenize a directory path
// against; it isn't part of the request body this proxy edits), so the
// only real fix is not naming the working directory after the client;
// this check exists to make sure that's actually noticed rather than
// silently leaking on every request for the life of the engagement.
func warnIfCWDMayLeak(cwd string, compiled *rules.Compiled, warn func(matched, pattern string)) {
	for _, re := range compiled.Block {
		if re.MatchString(cwd) {
			warn(cwd, re.String())
		}
	}
}

// cwdLeakAgent names who sends the working directory to the provider in a
// part of the request this proxy never rewrites: the top-level system field
// of a Messages API request. Claude Code puts a name built from the path
// there; OpenCode on the Messages API puts the path itself. OpenCode on
// Chat Completions sends it in an ordinary system message, which is
// scanned, so a block rule matching the path redacts it: "" then. With no
// agent configured for the proxy in this folder the agent is unknown, and
// the path is assumed to leak.
func cwdLeakAgent(claude, openCodeMessages, openCodeChat bool) string {
	switch {
	case claude:
		return "Claude Code"
	case openCodeMessages:
		return "OpenCode"
	case openCodeChat:
		return ""
	default:
		return "unknown"
	}
}

// cwdLeakReason says, for an agent from cwdLeakAgent, why the path is not
// redacted.
func cwdLeakReason(agent string) string {
	switch agent {
	case "Claude Code":
		return "Claude Code puts a name built from this path in its own system prompt. It is checked but not rewritten, so the name is sent."
	case "OpenCode":
		return "OpenCode on the Anthropic Messages API puts this path in the system prompt. It is checked but not rewritten: requests from here are refused, or sent with the path in them if the proxy runs with --allow-unscanned-system."
	default:
		return "Claude Code, and other agents on the Anthropic Messages API, put this path in the system prompt. It is checked but not rewritten: Claude Code's requests WILL be sent with it, unredacted; other agents' are refused, or sent if the proxy runs with --allow-unscanned-system."
	}
}

// cwdLeakLogger returns the warnIfCWDMayLeak callback for the proxy,
// worded for the agents this folder is set up for at addr (re-read on
// every call, so a rerun of the wizard is picked up on the next reload).
func cwdLeakLogger(logger *slog.Logger, addr string) func(matched, pattern string) {
	return func(matched, pattern string) {
		openCode := projectOpenCodeConfiguredFor(addr)
		messages := len(openCodeMessagesProviders(addr)) > 0
		agent := cwdLeakAgent(projectAlreadyConfiguredFor(addr), messages, openCode && !messages)
		if agent == "" {
			logger.Info("current directory matches a block-list pattern. This folder's OpenCode uses Chat Completions, which scans the path, so it is redacted there; Claude Code run in this folder would send it unredacted",
				"cwd", matched, "matched_pattern", pattern)
			return
		}
		if agent != "Claude Code" {
			logger.Warn("current directory matches a block-list pattern. "+cwdLeakReason(agent)+" Use a differently-named folder",
				"cwd", matched, "matched_pattern", pattern)
			return
		}
		logger.Warn("current directory matches a block-list pattern and WILL be sent to the upstream API unredacted. "+cwdLeakReason(agent)+" Consider running from a differently-named folder",
			"cwd", matched, "matched_pattern", pattern)
	}
}

// effectiveAllowPatterns merges rules.json's own Allow entries with the
// built-in curated allowlists (well-known dev platforms, OOB security-
// testing services; see redact.BuiltinAllowPatterns) unless an
// operator disabled one via --disable or `rules disable`
// ("allowlist.wellknown_platforms", "allowlist.security_testing_services",
// or the bare "allowlist" category to drop both). Unlike rules.json's
// own Allow list, the built-in ones aren't persisted anywhere; they're
// re-added fresh on every call, so disabling them takes effect the same
// reload cycle as any other category toggle.
func effectiveAllowPatterns(compiled *rules.Compiled) []*regexp.Regexp {
	return append(append([]*regexp.Regexp(nil), compiled.Allow...), redact.BuiltinAllowPatterns(compiled.Disabled)...)
}

// logRulesState logs the active ruleset at startup (prev == nil) or logs
// what changed on a reload (prev != nil). Added/removed disabled
// categories get their own WARN-level line each, since disabling
// detection is a real reduction in protection an operator should
// actually notice, not something that scrolls by as routine INFO noise.
func logRulesState(logger *slog.Logger, verb string, prev, cur *rules.Compiled) {
	logger.Info("rules "+verb,
		"disabled_count", len(cur.Disabled),
		"block_entries", len(cur.Block),
		// Domain entries (rules block --domain) are compiled apart from
		// the other block entries, so block_entries alone undercounts.
		"domain_entries", len(cur.ForcedDomains),
		"allow_entries", len(cur.Allow),
		"block_attachments", cur.BlockAttachments,
		"block_images", cur.BlockImages,
		"block_video", cur.BlockVideo,
		"block_audio", cur.BlockAudio,
	)
	prevDisabled := map[string]bool{}
	if prev != nil {
		prevDisabled = prev.Disabled
	}
	for name := range cur.Disabled {
		if !prevDisabled[name] {
			if isAllowlistCategory(name) {
				logger.Warn("allowlist category disabled: values normally exempted by this allowlist will now be redacted instead", "category", name)
			} else {
				logger.Warn("detection category disabled: real values in this category will NOT be redacted", "category", name)
			}
		}
	}
	for name := range prevDisabled {
		if !cur.Disabled[name] {
			logger.Info("detection category re-enabled", "category", name)
		}
	}

	// Same reasoning as above: a rules.json block entry with IsDomain
	// set that doesn't actually resolve to a real domain (a bad manual
	// edit, most likely) falls back to an ordinary literal block value
	// rather than being silently dropped -- see
	// rules.Compiled.UnresolvedDomainEntries's doc comment. There's no
	// interactive CLI to warn through for a hand-edited file, so this
	// is the warning: logged once per newly-appearing case, not on
	// every reload for one that was already there.
	prevUnresolved := map[string]bool{}
	if prev != nil {
		for _, v := range prev.UnresolvedDomainEntries {
			prevUnresolved[v] = true
		}
	}
	for _, v := range cur.UnresolvedDomainEntries {
		if !prevUnresolved[v] {
			logger.Warn(`block entry marked "is_domain" doesn't look like a real domain; treating it as an ordinary literal block value instead`, "value", v)
		}
	}
}

// isAllowlistCategory reports whether name is redact.CategoryAllowlist
// itself or one of its subcategories, the categories where disabling
// makes MORE get redacted rather than less, the opposite of every other
// category, so the disabled-category warning above needs different
// wording for these.
func isAllowlistCategory(name string) bool {
	return name == redact.CategoryAllowlist || strings.HasPrefix(name, redact.CategoryAllowlist+".")
}

// validEngagementNameRe restricts an engagement name to a short,
// unambiguous identifier: letters, digits, underscore, hyphen, 1-64
// chars. Deliberately no ".", "/", or "\": an engagement name (from
// --engagement, a hand-edited .redactproxy-engagement marker, or wizard
// input) containing something like "../../../../tmp/escaped-engagement"
// would otherwise pass straight through filepath.Join in engagementDir
// and land its entire tokens.db/rules.json/debug.log OUTSIDE --data-dir
// entirely, not just a cross-engagement collision, but an
// arbitrary-path write anywhere the process has permission to create
// directories.
var validEngagementNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// engagementDir returns (creating if needed) the per-engagement data
// directory under dataDir (or $HOME/.redactproxy if dataDir is empty).
// The single choke point every other path in this file (rulesPathFor,
// tokensDBPathFor, debugLogPathFor, runProxy's own dbPath) routes
// through, so validating engagement here, before it ever reaches
// filepath.Join, covers all of them at once; see
// validEngagementNameRe's doc comment for what this closes.
func engagementDir(dataDir, engagement string) (string, error) {
	if !validEngagementNameRe.MatchString(engagement) {
		return "", fmt.Errorf("invalid engagement name %q; must be 1-64 characters, letters/digits/underscore/hyphen only (no \".\", \"/\", or \"\\\")", engagement)
	}
	base := dataDir
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("determine home directory: %w", err)
		}
		base = filepath.Join(home, ".redactproxy")
	}
	dir := filepath.Join(base, "engagements", engagement)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create engagement directory: %w", err)
	}
	return dir, nil
}

// rulesPathFor returns the rules.json path for an engagement, creating
// its directory if needed. Shared by the wizard and rules subcommands.
func rulesPathFor(dataDir, engagement string) (string, error) {
	dir, err := engagementDir(dataDir, engagement)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "rules.json"), nil
}

// tokensDBPathFor returns the tokens.db path for an engagement, creating
// its directory if needed. Shared by runProxy and the tokens subcommand:
// bbolt allows only one process to hold this file open at a time, so
// `redactproxy tokens show/remove` cannot run concurrently with a
// running proxy for the same engagement (fails fast with bbolt's own
// timeout error, same as running two proxies on one engagement does).
func tokensDBPathFor(dataDir, engagement string) (string, error) {
	dir, err := engagementDir(dataDir, engagement)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tokens.db"), nil
}

// debugLogPathFor returns where this engagement's debug log lives, in the same
// directory as tokens.db/rules.json, deliberately: that directory
// defaults to $HOME/.redactproxy, outside any project working directory,
// and unlike those two files this one contains REAL client values when
// debug logging is enabled (see internal/debuglog's package doc comment
// for why), so it needs the same "not inside a Claude Code session's
// reach" placement, not the working folder the wizard configures
// .claude/settings.local.json for.
func debugLogPathFor(dataDir, engagement string) (string, error) {
	dir, err := engagementDir(dataDir, engagement)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "debug.log"), nil
}

// knownCategoryName reports whether name is a category ("cloud") or a
// category.subcategory ("cloud.aws") that exists, the same names
// `rules disable` accepts.
func knownCategoryName(name string) bool {
	for _, c := range redact.AllCategoryInfo() {
		if name == c.Category || name == c.Category+"."+c.Subcategory {
			return true
		}
	}
	return false
}

// checkUpstreamPlaceholder refuses the wizard's manual-provider
// skeleton URL (manualUpstreamPlaceholder) left unedited, so the proxy
// stops at startup with what to edit instead of starting and failing on
// the agent's first request.
func checkUpstreamPlaceholder(u *url.URL, fromFile bool, upstreamPath string) error {
	if !strings.Contains(strings.ToUpper(u.Host), manualValuePlaceholder) {
		return nil
	}
	if fromFile {
		return fmt.Errorf("the upstream in %s is still the wizard's placeholder (%s): put your provider's base URL there, or run 'redactproxy wizard' again", upstreamPath, u.Redacted())
	}
	return fmt.Errorf("--upstream %s is the wizard's placeholder, not a provider URL", u.Redacted())
}

// upstreamPathFor returns where this engagement's persisted --upstream
// override (if any) lives. Same directory as tokens.db/rules.json: an
// engagement talking to a non-Anthropic provider (e.g. z.ai) needs that
// choice to survive across `redactproxy` invocations without retyping
// --upstream every time, the same way rules.json survives without
// retyping --disable. Holds only the bare base URL, never a credential;
// the provider's own auth token is a Claude Code concern (it's sent as
// a header Claude Code already attaches, forwarded through untouched by
// buildUpstreamRequest) and lives in .claude/settings.local.json's env
// block instead, written by offerProjectSettings.
func upstreamPathFor(dataDir, engagement string) (string, error) {
	dir, err := engagementDir(dataDir, engagement)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "upstream.txt"), nil
}

// readPersistedUpstream returns this engagement's saved --upstream value.
// ok is false when there's no file yet (a plain Anthropic engagement
// that never needed one), not an error, mirroring
// engagementFromMarker's convention.
func readPersistedUpstream(path string) (value string, ok bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read %s: %w", path, err)
	}
	value = strings.TrimSpace(string(data))
	return value, value != "", nil
}

// writePersistedUpstream saves (or clears) an engagement's --upstream
// override. An empty value removes the file rather than writing an empty
// one, so switching an engagement back to real Claude leaves no stale
// file for a future reader to wonder about.
func writePersistedUpstream(path, value string) error {
	if value == "" {
		err := os.Remove(path)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
		return nil
	}
	return os.WriteFile(path, []byte(value+"\n"), 0o600)
}

// insideFolder reports whether path, which may be relative or lead through
// a link, is dir or in it.
func insideFolder(dir, path string) bool {
	real := func(p string) string {
		p, err := filepath.Abs(p)
		if err != nil {
			return p
		}
		// The end of the path may not exist yet.
		for rest, up := "", p; ; {
			if q, err := filepath.EvalSymlinks(up); err == nil {
				return filepath.Join(q, rest)
			}
			if filepath.Dir(up) == up {
				return p
			}
			rest, up = filepath.Join(filepath.Base(up), rest), filepath.Dir(up)
		}
	}
	rel, err := filepath.Rel(real(dir), real(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// pointsAt reports whether baseURL, from an agent's settings, is this proxy
// listening on addr. The names of the local host are one and the same.
func pointsAt(baseURL, addr string) bool {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" {
		return false
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || u.Port() != port {
		return false
	}
	return strings.EqualFold(u.Hostname(), host) || isLoopback(u.Host) && isLoopback(addr)
}

// projectAlreadyConfiguredFor reports whether the current working
// directory's .claude/settings.local.json already points
// ANTHROPIC_BASE_URL at addr, i.e. whether `redactproxy wizard` (or a
// hand edit) already did the job the "export ANTHROPIC_BASE_URL=..."
// startup instructions exist for, so those instructions don't tell the
// operator to do something that's already done. Any error (no such
// file, invalid JSON, no env block) is treated as "not configured":
// the safe default here is to SHOW the manual instructions, never hide
// them based on a guess.
func projectAlreadyConfiguredFor(addr string) bool {
	cwd, err := os.Getwd()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(cwd, ".claude", "settings.local.json"))
	if err != nil {
		return false
	}
	var settings struct {
		Env map[string]any `json:"env"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return false
	}
	base, _ := settings.Env["ANTHROPIC_BASE_URL"].(string)
	return pointsAt(base, addr)
}

// openCodeConfigFiles are the config files OpenCode reads in a folder, in
// the order they are merged here: a key in the later one wins.
var openCodeConfigFiles = []string{"opencode.jsonc", "opencode.json"}

// projectOpenCodeConfig is openCodeConfigAt for the current directory.
func projectOpenCodeConfig() (merged []byte, problems []string) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, nil
	}
	return openCodeConfigAt(cwd)
}

// openCodeConfigAt reads the OpenCode config files that apply in dir and
// returns them merged into one plain JSON object in the older (V1) key
// names (nil if there are none). problems names each file that exists but
// could not be read.
//
// The order is OpenCode's: the files of the folders above, up to the git
// root, then dir's own, then the same files in the .opencode folders,
// which win. Checked with OpenCode 2.0.29: a provider URL in
// .opencode/opencode.json is used over the one in opencode.json, so a
// check of the latter alone could call a folder safe whose requests go
// around the proxy. The user-level config is not read: it applies under
// all of these, and the check asks for each setting to be in the folder.
func openCodeConfigAt(dir string) (merged []byte, problems []string) {
	dirs := []string{dir}
	for d := dir; ; d = filepath.Dir(d) {
		if d != dir {
			dirs = append([]string{d}, dirs...)
		}
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			break
		}
		if filepath.Dir(d) == d {
			dirs = []string{dir} // not in a repository: only this folder counts
			break
		}
	}
	var paths []string
	for _, sub := range []string{"", ".opencode"} {
		for _, d := range dirs {
			for _, name := range openCodeConfigFiles {
				paths = append(paths, filepath.Join(d, sub, name))
			}
		}
	}
	cfg := map[string]any{}
	found := false
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		var one map[string]any
		if err == nil {
			err = json.Unmarshal(stripJSONC(data), &one)
		}
		if err != nil {
			name, relErr := filepath.Rel(dir, path)
			if relErr != nil {
				name = path
			}
			problems = append(problems, fmt.Sprintf("%s (%v)", name, err))
			continue
		}
		found = true
		mergeJSON(cfg, openCodeV1Keys(one))
	}
	if !found {
		return nil, problems
	}
	merged, _ = json.Marshal(cfg)
	return merged, problems
}

// mergeJSON puts add's keys into into, objects key by key, anything else
// replaced.
func mergeJSON(into, add map[string]any) {
	for k, v := range add {
		old, _ := into[k].(map[string]any)
		if sub, ok := v.(map[string]any); ok && old != nil {
			mergeJSON(old, sub)
			continue
		}
		into[k] = v
	}
}

// openCodeV1Keys returns cfg with OpenCode 2's names for what the checks
// here read put under the older ones, which OpenCode 2 still takes:
// providers.<id>.settings and .package for provider.<id>.options and
// .npm, and agents.title.model for small_model. Where a file has both,
// OpenCode uses the new one.
func openCodeV1Keys(cfg map[string]any) map[string]any {
	if v2, ok := cfg["providers"].(map[string]any); ok {
		v1 := map[string]any{}
		for id, p := range v2 {
			entry, _ := p.(map[string]any)
			as := map[string]any{}
			if o, ok := entry["settings"].(map[string]any); ok {
				as["options"] = o
			}
			if n, ok := entry["package"]; ok {
				as["npm"] = n
			}
			v1[id] = as
		}
		mergeJSON(cfg, map[string]any{"provider": v1})
	}
	agents, _ := cfg["agents"].(map[string]any)
	title, _ := agents["title"].(map[string]any)
	if m, ok := title["model"].(string); ok {
		cfg["small_model"] = m
	}
	return cfg
}

// stripJSONC turns JSON with comments ("//" and "/* */") and trailing
// commas, as OpenCode accepts, into plain JSON. Text inside strings is
// kept as it is. Comments go first, so a comma followed by a comment and
// then a closing bracket is still seen as trailing.
func stripJSONC(in []byte) []byte {
	return dropTrailingCommas(dropJSONComments(in))
}

// jsonStringEnd returns the index just past the string starting at in[i]
// (a '"'), or len(in) if it is not closed.
func jsonStringEnd(in []byte, i int) int {
	for j := i + 1; j < len(in); j++ {
		switch in[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(in)
}

func dropJSONComments(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		switch {
		case in[i] == '"':
			end := jsonStringEnd(in, i)
			out = append(out, in[i:end]...)
			i = end
		case bytes.HasPrefix(in[i:], []byte("//")):
			for i < len(in) && in[i] != '\n' {
				i++
			}
		case bytes.HasPrefix(in[i:], []byte("/*")):
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 4
		default:
			out = append(out, in[i])
			i++
		}
	}
	return out
}

func dropTrailingCommas(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		switch in[i] {
		case '"':
			end := jsonStringEnd(in, i)
			out = append(out, in[i:end]...)
			i = end
		case ',':
			rest := bytes.TrimLeft(in[i+1:], " \t\r\n")
			if len(rest) == 0 || (rest[0] != '}' && rest[0] != ']') {
				out = append(out, ',')
			}
			i++
		default:
			out = append(out, in[i])
			i++
		}
	}
	return out
}

// projectOpenCodeConfiguredFor reports whether the current working
// directory's OpenCode config has a provider whose base URL is this proxy
// at addr, as `redactproxy wizard` writes it.
func projectOpenCodeConfiguredFor(addr string) bool {
	data, _ := projectOpenCodeConfig()
	providers, _ := openCodeProviders(data)
	for _, p := range providers {
		if pointsAt(p.baseURL, addr) {
			return true
		}
	}
	return false
}

// openCodeProvider is what the checks below need of one provider.
type openCodeProvider struct{ npm, baseURL string }

// openCodeProviders reads the providers of an OpenCode config, each field
// on its own, so that one of an unexpected type hides nothing else.
// unread names the providers, or "provider" itself, with such a field.
func openCodeProviders(data []byte) (providers map[string]openCodeProvider, unread []string) {
	var cfg struct {
		Provider json.RawMessage `json:"provider"`
	}
	if json.Unmarshal(data, &cfg) != nil || cfg.Provider == nil {
		return nil, nil
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(cfg.Provider, &raw) != nil {
		return nil, []string{"provider"}
	}
	providers = map[string]openCodeProvider{}
	for id, data := range raw {
		var fields struct {
			NPM     json.RawMessage `json:"npm"`
			Options json.RawMessage `json:"options"`
		}
		var options struct {
			BaseURL json.RawMessage `json:"baseURL"`
		}
		var p openCodeProvider
		ok := json.Unmarshal(data, &fields) == nil
		ok = readField(fields.Options, &options) && ok
		ok = readField(fields.NPM, &p.npm) && ok
		ok = readField(options.BaseURL, &p.baseURL) && ok
		if !ok {
			unread = append(unread, "provider."+id)
		}
		providers[id] = p
	}
	slices.Sort(unread)
	return providers, unread
}

// readField unmarshals raw into v, if it is there at all, and reports
// whether it could.
func readField(raw json.RawMessage, v any) bool {
	return raw == nil || json.Unmarshal(raw, v) == nil
}

// openCodeLockdownGaps lists what the current directory's opencode.json
// lacks of the lockdown the wizard writes: sharing off, and only providers
// that go through this proxy at addr enabled and used as models, so no
// request goes to a provider directly. webSearch reports web search left
// on, which the wizard asks about, so it is a note, not a gap. A field of
// a type this check cannot read is listed as not verified.
func openCodeLockdownGaps(addr string) (missing []string, webSearch bool) {
	data, _ := projectOpenCodeConfig()
	if data == nil {
		return nil, false
	}
	var cfg struct {
		Share            json.RawMessage `json:"share"`
		WebSearch        json.RawMessage `json:"websearch"`
		EnabledProviders json.RawMessage `json:"enabled_providers"`
		Model            json.RawMessage `json:"model"`
		SmallModel       json.RawMessage `json:"small_model"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return []string{"opencode.json: not verified (not a JSON object)"}, false
	}
	providers, unread := openCodeProviders(data)
	notVerified := func(key string) {
		missing = append(missing, `"`+key+`": not verified (this check cannot read the value)`)
	}
	var proxied []string
	for id, p := range providers {
		if pointsAt(p.baseURL, addr) {
			proxied = append(proxied, id)
		}
	}
	slices.Sort(proxied)
	want := `"` + strings.Join(proxied, `", "`) + `"`
	var share string
	if !readField(cfg.Share, &share) {
		notVerified("share")
	} else if share != "disabled" {
		missing = append(missing, `"share": "disabled"`)
	}
	var enabled []string
	if !readField(cfg.EnabledProviders, &enabled) {
		notVerified("enabled_providers")
	} else if len(enabled) == 0 || slices.ContainsFunc(enabled, func(id string) bool { return !slices.Contains(proxied, id) }) {
		missing = append(missing, `"enabled_providers": [`+want+`] (only providers that go through this proxy)`)
	}
	for _, m := range []struct {
		key string
		raw json.RawMessage
	}{{"model", cfg.Model}, {"small_model", cfg.SmallModel}} {
		var val string
		if !readField(m.raw, &val) {
			notVerified(m.key)
			continue
		}
		provider, _, _ := strings.Cut(val, "/")
		if !slices.Contains(proxied, provider) {
			missing = append(missing, fmt.Sprintf(`"%s": a model of %s`, m.key, want))
		}
	}
	for _, key := range unread {
		notVerified(key)
	}
	var search *bool
	if !readField(cfg.WebSearch, &search) {
		notVerified("websearch")
		return missing, true // set to something, so taken as on
	}
	return missing, search == nil || *search
}

// openCodeMessagesProviders lists the providers in the current directory's
// OpenCode config that go through this proxy at addr on the Anthropic
// Messages API: those built on the Anthropic SDK, OpenCode's own anthropic
// provider, and any whose base URL is an Anthropic path. The Messages walk
// never rewrites the top-level system field (see collectPaths in jsonwalk),
// and OpenCode puts the working directory and AGENTS.md there.
func openCodeMessagesProviders(addr string) []string {
	data, _ := projectOpenCodeConfig()
	if data == nil {
		return nil
	}
	providers, _ := openCodeProviders(data)
	var ids []string
	for id, p := range providers {
		if !pointsAt(p.baseURL, addr) {
			continue
		}
		u, _ := url.Parse(p.baseURL) // pointsAt has parsed it
		rest := u.Path
		// Only these three: an OpenAI-format provider's base URL also ends
		// in /v1 (its SDK adds /chat/completions), so the path alone
		// cannot tell the two APIs apart.
		if p.npm == openCodeAnthropicSDK || id == "anthropic" || strings.Contains(rest, "/anthropic") {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// claudeBasePathFor is the path Claude Code's base URL needs on top of the
// listen address for this upstream: z.ai's bare host serves its Anthropic
// API under zaiAnthropicPath; every other upstream needs none.
func claudeBasePathFor(upstream string) string {
	if strings.TrimRight(upstream, "/") == zaiUpstreamURL {
		return zaiAnthropicPath
	}
	return ""
}

// projectHasClaudeMemoryNote reports whether the current working
// directory's CLAUDE.md already has the redaction-placeholder note (see
// claudeMemoryMarker in memory_cmd.go), so the startup banner's "run
// redactproxy memory" tip doesn't tell the operator to do something
// already done, the same reasoning as projectAlreadyConfiguredFor above.
func projectHasClaudeMemoryNote() bool {
	cwd, err := os.Getwd()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(cwd, "CLAUDE.md"))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), claudeMemoryMarker)
}

// projectHasMemoryNoteIn is projectHasClaudeMemoryNote for another
// instructions file, such as OpenCode's AGENTS.md.
func projectHasMemoryNoteIn(file string) bool {
	cwd, err := os.Getwd()
	if err != nil {
		return false
	}
	data, err := os.ReadFile(filepath.Join(cwd, file))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), claudeMemoryMarker)
}

// claudeSecuritySettings is the subset of .claude/settings.local.json
// missingSecuritySettings inspects. A named type, not an anonymous
// struct literal declared inline: the "couldn't parse it, treat every
// setting as absent" path needs to re-zero the value, and with an
// anonymous type that meant repeating the whole field list verbatim, two
// copies to keep identical for the compiler's sake alone.
type claudeSecuritySettings struct {
	DisableRemoteControl  bool           `json:"disableRemoteControl"`
	SkipWebFetchPreflight bool           `json:"skipWebFetchPreflight"`
	Env                   map[string]any `json:"env"`
	Permissions           struct {
		Deny []string `json:"deny"`
	} `json:"permissions"`
}

// missingSecuritySettings reports which of the wizard's protective
// settings (see offerProjectSettings in wizard.go) are absent from the
// current working directory's .claude/settings.local.json, as short,
// user-facing descriptions ready to print; empty if everything's
// already there. Checks against toolDenyRules/quietEnvDefaults directly
// (the same vars offerProjectSettings writes from) rather than a second
// hand-maintained list, so this can't silently fall out of sync with
// what the wizard actually adds.
//
// Someone who never ran `redactproxy wizard` (piped ANTHROPIC_BASE_URL
// in by hand, or copied an older settings file from before one of these
// settings existed) would have no way to know any of these gaps exist
// otherwise; this is what runProxy's startup warning uses to tell them
// exactly what's missing, not just that something might be.
func missingSecuritySettings() []string {
	var missing []string

	cwd, err := os.Getwd()
	if err != nil {
		return nil
	}

	var settings claudeSecuritySettings
	if data, readErr := os.ReadFile(filepath.Join(cwd, ".claude", "settings.local.json")); readErr == nil {
		if json.Unmarshal(data, &settings) != nil {
			// Invalid JSON: same "can't tell, so warn" stance as a
			// missing file. Reset to the zero value rather than
			// returning early (Unmarshal can leave a partially-filled
			// struct behind on error), so every setting below reads as
			// missing and the warning still fires.
			settings = claudeSecuritySettings{}
		}
	}

	for _, rule := range toolDenyRules {
		if !slices.Contains(settings.Permissions.Deny, rule) {
			missing = append(missing, fmt.Sprintf("permissions.deny: %q", rule))
		}
	}
	if !settings.DisableRemoteControl {
		missing = append(missing, "disableRemoteControl: true")
	}
	if !settings.SkipWebFetchPreflight {
		missing = append(missing, "skipWebFetchPreflight: true")
	}
	for k, v := range quietEnvDefaults {
		if !isSwitchedOn(settings.Env[k]) {
			missing = append(missing, fmt.Sprintf("env.%s = %q", k, v))
		}
	}
	slices.Sort(missing)
	return missing
}

// isSwitchedOn reports whether v, an environment value in Claude Code's
// settings, switches something on, as Claude Code reads it.
func isSwitchedOn(v any) bool {
	switch strings.ToLower(fmt.Sprint(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// maxMiBFlagValue is the largest value any "size in MiB" flag can take
// before converting it to bytes (value << 20) overflows int64.
const maxMiBFlagValue = math.MaxInt64 >> 20

// checkMiBFlag validates one "size in MiB" flag. Both ends of the range
// matter for the same reason, and it isn't obvious from either: every
// consumer of these values treats a non-positive byte count as "use the
// built-in default" rather than as an error (see proxyserver.New and
// debuglog.NewRotatingWriter), so a negative input, or one large enough
// that shifting it left by 20 wraps past int64 and comes out negative,
// silently starts the proxy with a limit nobody asked for and no sign
// anything was wrong. Rejecting both here is what turns a typo into a
// message instead of a surprise.
func checkMiBFlag(name string, mib, defaultMiB int64) error {
	if mib < 0 {
		return fmt.Errorf("%s must not be negative, got %d; a non-positive value would silently fall back to the %d MiB default instead of erroring", name, mib, defaultMiB)
	}
	if mib > maxMiBFlagValue {
		return fmt.Errorf("%s is too large, got %d (maximum %d); converting it to bytes overflows, which would silently fall back to the %d MiB default instead of erroring", name, mib, int64(maxMiBFlagValue), defaultMiB)
	}
	return nil
}

// splitHostList parses --allow-host: comma-separated names, blanks
// dropped.
func splitHostList(s string) []string {
	var hosts []string
	for h := range strings.SplitSeq(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// nonLoopbackWarning is logged at startup when --allow-non-loopback lets
// the proxy bind somewhere other than loopback.
const nonLoopbackWarning = "--listen is not a loopback address: this proxy is reachable from the network and has no authentication. Anyone who can reach it can send requests through it, and since every response is detokenized, get this engagement's real values back. Only run it this way on a network you fully control, with the port firewalled"

// checkListenAddr decides whether runProxy may bind listen. A loopback
// address is always fine. Anything else -- a LAN IP, 0.0.0.0, or the
// bare ":8787" shorthand that binds every interface (see isLoopback) --
// is refused unless the operator passed --allow-non-loopback, in which
// case exposed is true and the caller warns.
//
// Opt-in rather than forbidden outright: running Claude Code on one
// machine (a VM, a container, a jump box) against a proxy on another is
// a legitimate setup. But the risk is larger than "client data crosses
// the network": the proxy has no authentication, and it detokenizes
// every response, so any peer with an API key of its own can ask the
// model to repeat placeholder values and read the real ones back. That
// is why the flag is explicit, and the warning says so in those terms.
func checkListenAddr(listen string, allowNonLoopback bool) (exposed bool, err error) {
	// A service name ("127.0.0.1:http") would be looked up and bound as
	// its port, 80 here; only a number is what anyone means.
	if _, port, splitErr := net.SplitHostPort(listen); splitErr == nil && !validPort(port) {
		return false, fmt.Errorf("--listen %q: the port must be a number from 0 to 65535", listen)
	}
	if isLoopback(listen) {
		return false, nil
	}
	if !allowNonLoopback {
		return false, fmt.Errorf("--listen %q is not a loopback address; refusing to bind. This proxy handles real, sensitive data and has no authentication, so anyone who can reach it can read that data back. If you really need it reachable from another machine, pass --allow-non-loopback as well and read the warning it prints", listen)
	}
	return true, nil
}

// validPort reports whether port is written in plain digits and is at
// most 65535. strconv.Atoi alone also takes "+8787" and "-0", which bind
// but would be copied as written into an agent's settings URL.
func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n <= 65535
}

// checkWizardListen checks the --listen the wizard writes into the
// agent's settings: it needs a host and a real port, since the agent
// connects to exactly this address, and port 0 (any free port) can't be
// known in advance. A non-loopback address is allowed, as the proxy can
// be started with --allow-non-loopback.
func checkWizardListen(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || host == "" || !validPort(port) || port == "0" || strings.TrimLeft(port, "0") != port {
		return fmt.Errorf("--listen %q: give a host and a port from 1 to 65535, e.g. 127.0.0.1:8787", listen)
	}
	return nil
}

// isLoopback reports whether addr (a --listen value) resolves to a
// loopback-only bind. An empty host (the shorthand ":8787", one of the
// most common ways to write a listen address in Go/Unix tooling) is
// deliberately NOT treated as loopback: net.Listen("tcp", ":8787")
// genuinely binds every interface: it reports its own address as
// [::]:8787 and accepts connections from other hosts on the network,
// not "unspecified, assume safe." Getting this one check
// wrong defeats the entire point of it; this proxy handles real client
// PII in transit and its own --listen flag help text promises "loopback
// only, never expose this to the network."
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
