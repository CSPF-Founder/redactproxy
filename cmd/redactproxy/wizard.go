package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CSPF-Founder/redactproxy/internal/redact"
	"github.com/CSPF-Founder/redactproxy/internal/rules"
)

// runWizard interactively collects customer name variations and domains
// for one engagement and adds them to its block list with high
// confidence: i.e. always redact these, not just "if a built-in
// detector happens to recognize the shape". It's a normal separate
// invocation of this binary (`redactproxy wizard --engagement X`), not
// something that needs a running proxy to talk to: it just edits the
// same rules.json a running proxy for that engagement is already
// watching, so entries apply within a couple of seconds with no
// restart, the SAME mechanism as `rules block`/`allow`, just with an
// interactive prompt instead of one CLI argument at a time. Can
// be re-run at any time, including against an engagement whose proxy is
// already running mid-session.
func runWizard(args []string) error {
	fs := flag.NewFlagSet("redactproxy wizard", flag.ExitOnError)
	setUsage(fs)
	engagementFlag := fs.String("engagement", "", "engagement name (interactive picker if omitted and this folder has no marker yet; see .redactproxy-engagement)")
	dataDir := fs.String("data-dir", "", "base directory for engagement data (default: $HOME/.redactproxy)")
	listen := fs.String("listen", defaultListenAddr, "address the proxy will listen on; used to pre-configure this folder's agent settings (Claude Code, OpenCode), must match what you actually start redactproxy with")
	promptReminder := fs.Bool("prompt-reminder", false, "add the per-prompt reminder without asking: a Claude Code hook in this folder's settings that repeats a one-line reminder of the placeholder rules on every prompt. Helps in long sessions, where the CLAUDE.md note is far back in the conversation; adds about 60 words to each prompt. Without this flag the wizard asks")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkWizardListen(*listen); err != nil {
		return err
	}
	if !isLoopback(*listen) {
		fmt.Printf("note: %s is not a loopback address; start the proxy with --allow-non-loopback as well\n", *listen)
	}

	reader := bufio.NewReader(os.Stdin)

	engagement := *engagementFlag
	if engagement == "" {
		name, ok, err := engagementFromMarker()
		if err != nil {
			return err
		}
		if ok {
			engagement = name
		}
	}
	if engagement == "" {
		picked, err := promptForEngagement(reader, *dataDir)
		if err != nil {
			return err
		}
		engagement = picked
	}
	path, err := rulesPathFor(*dataDir, engagement)
	if err != nil {
		return err
	}
	if err := rememberEngagement(engagement); err != nil {
		fmt.Printf("(couldn't remember this folder's engagement for next time: %v)\n", err)
	}

	fmt.Printf("redactproxy setup wizard, engagement %q\n", engagement)
	fmt.Println("Entries you add here are redacted with high confidence: exact")
	fmt.Println("string matches, applied in addition to the built-in detectors.")
	fmt.Println("If redactproxy is already running for this engagement, these apply")
	fmt.Println("automatically within a couple of seconds, no restart needed.")
	fmt.Println()

	dateStr := time.Now().Format("2006-01-02")

	// Collected into a plain local slice, not a *rules.Config loaded up
	// front: prompting here is interactive and can block on user input
	// for as long as someone takes to type, and holding the rules.json
	// lock (see rules.WithLock) for that whole span would block every
	// other command touching this engagement (the proxy's own startup,
	// any `rules` command run from another terminal) for as long as the
	// wizard sits open. Loading fresh and merging these in happens only
	// at the very end, under the lock, for just as long as the actual
	// Save takes.
	//
	// Distinct notes per prompt (not one shared "wizard <date>") so a
	// saved entry's origin and kind stay legible in `rules show` months
	// later without having to guess whether e.g. "XyzExampleCorp" was typed as
	// a customer-name variant or a domain.
	var newEntries []rules.Entry
	total := 0
	total += promptLines(reader, "Customer name variations (legal name, abbreviations, product names, one per line, blank line to move on):", "wizard "+dateStr+", customer name", false, &newEntries)
	for i := range newEntries {
		newEntries[i].Label = clientLabel
	}
	fmt.Println("For people's names, addresses or other private text, run:")
	fmt.Printf("  %s --label name \"Maria Quill\"\n\n", withOptions("redactproxy rules block --engagement "+shellWord(engagement), defaultListenAddr, *dataDir))
	// isDomain: true on this prompt specifically. An entry collected here
	// is, by the question asked, a domain, and that's the whole trigger
	// for the structure-preserving domain-token treatment (see
	// rules.Compiled.ForcedDomains): the same token everywhere the domain
	// appears, bare or as a subdomain, in an email, or in a URL, rather
	// than an opaque block token matching only the literal text typed
	// here. Without it, the wizard, the documented main entry point,
	// silently produced weaker entries than `rules block --domain` does
	// for the identical value. Safe to set unconditionally: Compile()
	// falls back to an ordinary literal block entry for anything that
	// doesn't actually resolve to a domain (see Entry.IsDomain), so a
	// non-domain typed at this prompt is still blocked, just without the
	// upgrade.
	total += promptLines(reader, "Domains, also the internal Active Directory one, such as acme.corp (one per line, blank line to finish):", "wizard "+dateStr+", domain", true, &newEntries)
	// Read without the lock, only to leave out questions already settled.
	var existing []rules.Entry
	if cfg, err := rules.Load(path); err == nil {
		existing = cfg.Block
	}
	newEntries = append(newEntries, offerNameForms(reader, newEntries, existing, "wizard "+dateStr)...)
	dropUnfitLabels(newEntries, existing)

	fmt.Println()
	client := offerClientChoice(reader)
	media := offerMediaSettings(reader, path, client)
	checkBase64 := offerBase64Check(reader, path)

	if err := withRulesLock(path, func(out io.Writer) error {
		cfg, err := rules.Load(path)
		if err != nil {
			return err
		}
		// Make rules.json self-documenting from the very first file an
		// engagement gets, not just the first time the proxy happens to
		// run: every known category listed with its enabled state and
		// description (see EnsureAllCategories's doc comment).
		categoriesChanged, dropped := cfg.EnsureAllCategories(redact.AllCategoryInfo())
		warnDroppedCategories(dropped)
		total = addNewBlockEntries(out, cfg, newEntries)
		attachmentsChanged := media.apply(cfg)
		attachmentsChanged = setBase64Check(cfg, checkBase64) || attachmentsChanged

		if total == 0 && !categoriesChanged && !attachmentsChanged {
			sayln(out, "no entries added, nothing to save")
			return nil
		}
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("internal error building entries: %w", err)
		}
		if err := cfg.Save(path); err != nil {
			return err
		}
		if total > 0 {
			sayf(out, "\nsaved %d new entr%s to %s\n", total, plural(total), path)
		} else if attachmentsChanged {
			sayf(out, "\nsaved the settings to %s\n", path)
		} else {
			sayf(out, "\nsaved %s (categories initialized, no block entries added)\n", path)
		}
		return nil
	}); err != nil {
		return err
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get working directory: %w", err)
	}

	if client.claudeCode() {
		fmt.Println()
		fmt.Println("IMPORTANT: name this folder after an engagement code, not the client. Claude")
		fmt.Println("Code puts its folder path, and a name built from it, into the system prompt of")
		fmt.Println("every request. It is checked but not rewritten. With Claude Code the proxy warns")
		fmt.Println("you and sends it; other agents are refused if sensitive data is found. So if this")
		fmt.Println("folder, or any parent of it, is named after the client, that name IS sent to the")
		fmt.Println("provider on every request, whatever is in rules.json.")
	}

	debugLogPath, err := debugLogPathFor(*dataDir, engagement)
	if err != nil {
		return err
	}
	upstreamPath, err := upstreamPathFor(*dataDir, engagement)
	if err != nil {
		return err
	}

	fmt.Println()
	currentUpstream, _, err := readPersistedUpstream(upstreamPath)
	if err != nil {
		return err
	}
	newUpstream, providerEnv, removeEnvKeys, plan := offerProviderSettingsFor(reader, currentUpstream, client)
	rerun := withOptions("redactproxy wizard", *listen, *dataDir)
	if stop := checkProviderSwitch(reader, cwd, *listen, rerun, currentUpstream, newUpstream, client); stop {
		return nil
	}
	inUse := claudeSettingsThroughProxy(cwd, *listen) || openCodeThroughProxy(cwd, *listen)
	// Saved only after the agents' settings below: see
	// saveUpstreamAfterAgents.
	if newUpstream == "" {
		fmt.Println("this engagement will proxy to real Claude (api.anthropic.com)")
	} else {
		fmt.Printf("this engagement will proxy to %s (no need to pass --upstream again from here)\n", newUpstream)
	}
	zai := newUpstream == zaiUpstreamURL
	// Checked once the API OpenCode uses is known: on Chat Completions its
	// path is scanned, so a match is redacted there.
	warnWizardCWDLeak(cwd, path, cwdLeakAgent(client.claudeCode(),
		client.openCode() && (newUpstream == "" || zai && plan != nil && plan.messages),
		client == clientOpenCode && zai && plan != nil && !plan.messages))

	var wroteMemory, wroteSettings, wroteOpenCode, openCodeKeySaved, wroteAgents bool
	if client.claudeCode() {
		fmt.Println()
		wroteMemory = offerClaudeMemory(reader, cwd)
		fmt.Println()
		basePath := ""
		if zai {
			basePath = zaiAnthropicPath
		}
		wroteSettings = offerProjectSettingsAt(reader, cwd, *listen, basePath, debugLogPath, providerEnv, removeEnvKeys)
		// The per-prompt reminder is a Claude Code hook; OpenCode has no
		// simple equivalent, so it is offered for Claude Code only.
		offerPromptReminder(reader, filepath.Join(cwd, ".claude", "settings.local.json"), wroteSettings, *promptReminder)
	}
	// An older z.ai folder moving to the bare host: the same provider and
	// key, so Claude Code's settings follow along if the step above did not
	// rewrite them.
	sameZAI := zai && currentUpstream == zaiLegacyUpstreamURL
	if sameZAI && !wroteSettings {
		migrateLegacyZAIClaudeBaseURL(cwd, *listen)
	}
	openCodeManual := false
	if client.openCode() {
		fmt.Println()
		wroteAgents = offerMemoryNote(reader, cwd, "AGENTS.md")
		if zai && plan != nil {
			fmt.Println()
			if currentUpstream == zaiUpstreamURL || currentUpstream == zaiLegacyUpstreamURL {
				// Read after Claude Code's settings were written above, so
				// a key typed this run is the one found.
				plan.claudeKey = existingClaudeKey(cwd)
			}
			wroteOpenCode, openCodeKeySaved = offerOpenCodeSettings(reader, cwd, *listen, *plan)
		} else if newUpstream == "" {
			fmt.Println()
			key := offerAnthropicKey(reader)
			wroteOpenCode, openCodeKeySaved = offerOpenCodeClaudeSettings(reader, cwd, *listen, key)
			if wroteOpenCode {
				printOpenCodeClaudeNotes()
			}
		} else {
			openCodeManual = true
		}
	}
	if client == clientOther {
		// Which file another agent reads its instructions from is not
		// known here, so the note is printed for the user to place.
		fmt.Println()
		fmt.Println("To explain the redaction placeholders to your agent, add the note to the")
		fmt.Println("instructions file it reads (AGENTS.md for many agents):")
		fmt.Println("  redactproxy memory --write <file>")
	}
	switched, err := saveUpstreamAfterAgents(upstreamPath, currentUpstream, newUpstream, cwd, *listen, rerun,
		client.claudeCode() && !wroteSettings && !sameZAI, client.openCode() && !wroteOpenCode)
	if err != nil {
		return err
	}
	if switched && inUse && !sameZAI {
		fmt.Println()
		fmt.Println("Provider changed. Start a new conversation: the old one may not work with the new provider.")
	}

	fmt.Println()
	fmt.Println("Next: start the proxy:")
	fmt.Println("  " + withOptions("redactproxy", *listen, *dataDir))
	fmt.Println(markerNote(engagement))
	if client.claudeCode() {
		if wroteSettings {
			fmt.Println("Then just run `claude` in this folder; it'll pick up the proxy automatically.")
		} else {
			basePath := ""
			if zai {
				basePath = zaiAnthropicPath
			}
			fmt.Println("Then, in another shell, in this folder:")
			fmt.Printf("  export ANTHROPIC_BASE_URL=http://%s%s\n  claude\n", *listen, basePath)
		}
		if !wroteMemory {
			fmt.Println("(run `redactproxy memory --write ./CLAUDE.md` any time to add the placeholder-value explanation)")
		}
	}
	if client.openCode() && wroteOpenCode {
		if !openCodeKeySaved && !zai {
			fmt.Printf("OpenCode has no Anthropic API key in opencode.json yet: rerun `%s`\n", rerun)
			fmt.Println("and enter one before running `opencode` in this folder.")
		} else if !openCodeKeySaved {
			fmt.Println("For OpenCode, save your z.ai key once if you haven't (it stays in OpenCode's own store):")
			fmt.Println("  opencode auth login")
			fmt.Printf("and %s. Then run `opencode` in this folder.\n", plan.openCodeLoginStep())
		} else {
			fmt.Println("Then run `opencode` in this folder; it'll pick up the proxy automatically.")
		}
	}
	if client.openCode() && !wroteAgents {
		fmt.Println("(run `redactproxy memory --write ./AGENTS.md` any time to add the placeholder-value explanation)")
	}
	if client == clientOther || openCodeManual {
		printManualClientGuide(client, *listen, newUpstream, plan)
	}
	return nil
}

// mediaSettings holds the wizard's answers for media that can't be
// redacted; "" leaves a setting as it is.
type mediaSettings struct{ attachments, images, video, audio string }

// apply copies the answers into cfg and reports whether any changed.
func (m mediaSettings) apply(cfg *rules.Config) bool {
	changed := false
	for _, f := range []struct {
		dst *string
		v   string
	}{
		{&cfg.Attachments, m.attachments}, {&cfg.Images, m.images},
		{&cfg.Video, m.video}, {&cfg.Audio, m.audio},
	} {
		if f.v != "" && f.v != *f.dst {
			*f.dst, changed = f.v, true
		}
	}
	return changed
}

// offerMediaSettings asks whether requests carrying a file attachment
// (such as a PDF) or an image should be blocked, and, for an agent other
// than Claude Code (which cannot send them), a video or an audio. Each
// defaults to the engagement's current setting (block for a new one).
// If the current settings could not be read, nothing is asked or
// changed. All can be changed later with
// `redactproxy rules attachments|images|video|audio allow|block`.
func offerMediaSettings(r *bufio.Reader, path string, client clientChoice) (m mediaSettings) {
	cfg, err := rules.Load(path)
	if err != nil {
		fmt.Printf("(couldn't read the current media settings, leaving them as they are: %v)\n", err)
		return m
	}
	pick := func(block bool) string {
		if block {
			return rules.MediaBlock
		}
		return rules.MediaAllow
	}
	fmt.Println()
	fmt.Println("File attachments (PDFs and other files) and images can't be redacted: the")
	fmt.Println("proxy can't read inside them, so a client name in a PDF or a screenshot")
	fmt.Println("reaches the provider. Titles, file names and plain-text documents are")
	fmt.Println("redacted either way. Blocking one refuses any request that carries it.")
	m.attachments = pick(promptYesNo(r, "Block file attachments?", rules.MediaBlocked(cfg.Attachments)))
	m.images = pick(promptYesNo(r, "Block images (this also stops screenshots and pasted pictures)?", rules.MediaBlocked(cfg.Images)))
	if client != clientClaudeCode {
		fmt.Println("Video and audio can't be redacted either. Claude Code can't send them; OpenCode")
		fmt.Println("and other agents on the Chat Completions API can.")
		m.video = pick(promptYesNo(r, "Block video?", rules.MediaBlocked(cfg.Video)))
		m.audio = pick(promptYesNo(r, "Block audio (recordings and voice clips)?", rules.MediaBlocked(cfg.Audio)))
	}
	return m
}

const base64Category = redact.CategoryEncoded + "." + redact.SubcategoryBase64

// offerBase64Check asks whether to look inside base64. The default is the
// engagement's current setting (on for a new one). It returns nil, and
// asks nothing, if that could not be read.
func offerBase64Check(r *bufio.Reader, path string) *bool {
	cfg, err := rules.Load(path)
	if err != nil {
		return nil // offerMediaSettings has said so
	}
	compiled, err := cfg.Compile()
	if err != nil {
		return nil
	}
	fmt.Println()
	fmt.Println("Config files, Kubernetes secrets and PowerShell commands often carry base64.")
	fmt.Println("When a piece is replaced, the model cannot read it directly, but it can still")
	fmt.Println("decode it with a shell command.")
	on := promptYesNo(r, "Check base64 text for sensitive data, and replace it if any is found?",
		!compiled.Disabled[redact.CategoryEncoded] && !compiled.Disabled[base64Category])
	if !on {
		fmt.Println("WARNING: " + redact.Base64Warning)
	}
	return &on
}

// setBase64Check stores the answer in cfg and reports whether it changed
// anything.
func setBase64Check(cfg *rules.Config, on *bool) bool {
	if on == nil {
		return false
	}
	state := cfg.Categories[base64Category]
	if state.Enabled == *on {
		return false
	}
	state.Enabled = *on
	cfg.Categories[base64Category] = state
	return true
}

// warnWizardCWDLeak warns if the folder's path matches a block rule and
// agent (from cwdLeakAgent) would send it unredacted.
func warnWizardCWDLeak(cwd, rulesPath, agent string) {
	cfg, err := rules.Load(rulesPath)
	if err != nil {
		return
	}
	compiled, err := cfg.Compile()
	if err != nil {
		return
	}
	warnIfCWDMayLeak(cwd, compiled, func(matched, pattern string) {
		if agent == "" {
			fmt.Printf("\nNOTE: this folder's path (%q) matches your block-list pattern %q.\nOpenCode's Chat Completions requests carry it redacted; Claude Code run here would not.\n", matched, pattern)
			return
		}
		if agent != "Claude Code" {
			fmt.Printf("\nWARNING: this folder's path (%q) currently matches your own block-list pattern %q.\n%s\nUse a different folder name.\n", matched, pattern, cwdLeakReason(agent))
			return
		}
		fmt.Printf("\nWARNING: this folder's path (%q) currently matches your own block-list pattern %q:\nit WILL be sent unredacted on every request from here. %s\nConsider a different folder name.\n", matched, pattern, cwdLeakReason(agent))
	})
}

// offerClaudeMemory asks whether to append the placeholder-value
// explanation (see memory_cmd.go) to this folder's CLAUDE.md, reusing
// the exact same snippet `redactproxy memory` prints, one source of
// truth for the text regardless of which entry point wrote it.
func offerClaudeMemory(r *bufio.Reader, cwd string) bool {
	return offerMemoryNote(r, cwd, "CLAUDE.md")
}

// offerMemoryNote is offerClaudeMemory for the given instructions file:
// CLAUDE.md for Claude Code, AGENTS.md for OpenCode and most other agents.
func offerMemoryNote(r *bufio.Reader, cwd, file string) bool {
	path := filepath.Join(cwd, file)
	if note, err := readNote(path); err == nil && note.state != noteAbsent {
		return offerNoteUpdate(r, path, file, note)
	}
	if !promptYesNo(r, fmt.Sprintf("Add a note explaining the redaction placeholders to %s (%s)?", file, path), true) {
		return false
	}
	wrote, err := appendClaudeMemoryIfAbsent(path)
	if err != nil {
		fmt.Printf("could not write %s: %v\n", path, err)
		return false
	}
	if wrote {
		fmt.Printf("appended the redaction-placeholder note to %s\n", path)
	} else {
		fmt.Printf("%s already has this note, left unchanged\n", path)
	}
	return true
}

// providerPrimaryModelEnvKeys select the model used for the main
// session: what a fresh launch, /model opus, and /model sonnet all
// resolve to. Per docs.claude.com's env-vars and model-config
// references (checked 2026-08-14):
//   - ANTHROPIC_MODEL is the main session model, and takes precedence
//     over a user's own saved "model" setting; without it, an operator
//     who already has a personal default model pinned globally (from an
//     unrelated Claude project) would have that literal Anthropic model
//     ID sent to this provider on first launch, before any alias
//     resolution below ever applies.
//   - ANTHROPIC_DEFAULT_OPUS_MODEL/_SONNET_MODEL resolve the opus/sonnet
//     aliases (what /model opus and /model sonnet select) to this
//     provider's model.
var providerPrimaryModelEnvKeys = []string{
	"ANTHROPIC_MODEL",
	"ANTHROPIC_DEFAULT_OPUS_MODEL",
	"ANTHROPIC_DEFAULT_SONNET_MODEL",
}

// providerBackgroundModelEnvKeys select the model used for lighter-
// weight work: the haiku alias and Claude Code's own internal
// background calls (see docs.claude.com/docs/en/costs#background-token-usage).
// A provider with tiered models (a cheaper/faster one alongside its main
// model, plausible for the same reason Anthropic offers Haiku alongside
// Opus/Sonnet) may want a different value here than
// providerPrimaryModelEnvKeys; a single-model provider just gets the
// same value in both, which is what offerProviderSettings defaults to
// unless the operator asks to split them.
//
// CLAUDE_CODE_SUBAGENT_MODEL is deliberately NOT here, even though it's
// model-selection-shaped: per docs.claude.com/docs/en/env-vars, it
// "overrides... the subagent definition's model frontmatter"; a
// specific subagent that was deliberately written to need the stronger
// primary-tier model would get silently downgraded to whatever's picked
// here for background work, which is a real behavior change, not a
// values-config choice. z.ai's own published configuration (see
// zaiUpstreamURL's doc comment) doesn't set it either; subagents
// resolve through the ordinary opus/sonnet/haiku alias mechanism
// instead, using whichever tier each subagent's own frontmatter already
// asks for. Still cleaned up on a switch to Claude (see
// providerCleanupOnlyEnvKeys) in case a legacy config set it.
var providerBackgroundModelEnvKeys = []string{
	"ANTHROPIC_DEFAULT_HAIKU_MODEL",
}

// providerModelEnvKeys is every model-selection key offerProviderSettings
// might set, primary and background combined.
var providerModelEnvKeys = append(append([]string{}, providerPrimaryModelEnvKeys...), providerBackgroundModelEnvKeys...)

// providerCleanupOnlyEnvKeys are env keys offerProviderSettings never
// writes going forward, but that a legacy config might still have set;
// see each one's own reasoning: ANTHROPIC_SMALL_FAST_MODEL (deprecated,
// see providerBackgroundModelEnvKeys' sibling reasoning for
// ANTHROPIC_DEFAULT_HAIKU_MODEL replacing it) and CLAUDE_CODE_SUBAGENT_MODEL
// (see providerBackgroundModelEnvKeys' doc comment for why it's no
// longer set). Included in providerEnvKeys purely so a switch back to
// Claude clears them out too, not because anything here still writes
// them.
var providerCleanupOnlyEnvKeys = []string{"ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"}

// providerEnvKeys are every env key a non-Claude provider setup might
// have set: the full set cleared from .claude/settings.local.json when
// an engagement switches back to real Claude, so no stale auth token or
// foreign model name lingers once it no longer applies.
//
// ANTHROPIC_API_KEY is included for a different reason than the rest:
// this wizard doesn't ask for it as provider input, but a non-Claude
// provider choice always blanks it (see offerProviderSettings) as a
// safety measure, so it also needs clearing back out on a later switch
// to Claude; see that same doc comment for why leaving it blank
// matters in the first place.
//
// CLAUDE_CODE_AUTO_COMPACT_WINDOW and API_TIMEOUT_MS are z.ai-specific
// performance tuning (see offerZAISettings) that real Claude has no use
// for, so they're cleared the same way as everything else here.
var providerEnvKeys = append(append([]string{
	"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY",
	"CLAUDE_CODE_AUTO_COMPACT_WINDOW", "API_TIMEOUT_MS",
}, providerModelEnvKeys...), providerCleanupOnlyEnvKeys...)

// zaiUpstreamURL is z.ai's bare host: each client's base URL adds the
// path of the API it speaks (zaiAnthropicPath for Claude Code; see
// wizard_clients.go). The values below are z.ai's own published
// Anthropic-Messages-API-compatible configuration
// (docs.z.ai/devpack/tool/claude#manual-configuration, checked
// 2026-12-12). The "[1m]" suffix on the model names is Claude Code's own
// marker for a 1M-token context window: Claude Code strips it, and z.ai
// receives the bare model id (checked 2026-12-12). Bearer auth (ANTHROPIC_AUTH_TOKEN, not ANTHROPIC_API_KEY),
// a DIFFERENT model for the opus/sonnet tier than for haiku/background
// work (not the same value everywhere), and two performance-tuning vars
// a longer request timeout (API_TIMEOUT_MS, milliseconds) and a wider
// auto-compact window (CLAUDE_CODE_AUTO_COMPACT_WINDOW, tokens) than
// Claude Code's own defaults, presumably tuned for z.ai's own latency
// and context-handling characteristics. Hardcoded rather than asked
// for, since z.ai is a known, verified integration, not an arbitrary
// provider; see offerManualProviderSettings for the escape hatch when
// that's not true.
const (
	zaiUpstreamURL       = "https://api.z.ai"
	zaiPrimaryModel      = "glm-5.4[1m]"
	zaiBackgroundModel   = "glm-5.3-flash[1m]"
	zaiAPITimeoutMS      = "3000000"
	zaiModelsCheckedOn   = "2026-12-12"
	zaiModelsDocsURL     = "https://docs.z.ai/devpack/tool/claude"
	zaiAutoCompactWindow = "1000000"
)

// manualUpstreamPlaceholder and manualValuePlaceholder mark every value
// offerManualProviderSettings writes as deliberately non-functional;
// see its doc comment.
const (
	manualUpstreamPlaceholder = "https://REPLACE-ME.example.com"
	manualValuePlaceholder    = "REPLACE-ME"
)

// offerProviderSettings asks which API this engagement talks to, and
// returns what runWizard needs to act on that choice: the upstream base
// URL to persist (empty means real Anthropic, no override needed; see
// upstreamPathFor's doc comment), env vars to set, and env vars to
// remove. Re-running the wizard and answering differently switches an
// engagement between choices at any time. EVERY choice (including
// Claude's) returns providerEnvKeys as its removal baseline, not just
// the newly-chosen provider's own set, so a switch in any direction
// (Claude to z.ai, z.ai to Manual, Manual back to Claude, or re-running
// the same choice with a prompt left blank) can never leave a previous
// provider's auth token, model name, or perf-tuning var behind; only
// what the newly-picked choice actually sets survives, everything else
// in that shared key space is cleared.
//
// Only three choices are offered, deliberately, rather than free-text
// prompts for an arbitrary provider's URL/token/model: Claude needs no
// input at all (see below), z.ai is a known, verified integration that
// can be fully auto-configured from one API key, and anything else gets
// a placeholder skeleton rather than a guess (see
// offerManualProviderSettings): a wrong guess at, say, which auth
// header a random provider expects fails silently rather than loudly,
// which is worse than making the operator fill it in themselves. Adding
// another fully-supported provider like z.ai is a code change (a new
// offerXSettings function following the same shape), not a config
// option; see CONTRIBUTING.md's "Adding a provider" section.
//
// No API key is ever asked for real Claude; Claude Code's own existing
// authentication (subscription login, or however it's already
// configured) reaches the upstream exactly as before, since
// buildUpstreamRequest forwards every client header untouched; this
// proxy only ever needs to know an upstream URL for that path, never a
// credential.
//
// That same "every header forwarded untouched" behavior is also why
// picking z.ai or manual unconditionally blanks ANTHROPIC_API_KEY in
// this folder's env block: if the operator (or their shell, or their
// user-level Claude settings) already has a REAL Anthropic API key set
// there, and this folder's ANTHROPIC_BASE_URL now points elsewhere, that
// real Anthropic credential would otherwise go out as a header on every
// request this proxy forwards, straight to that third party, not
// Anthropic. Blanking it here overrides any inherited value for this
// project specifically (matches a real, independently-published z.ai
// manual-configuration reference, which blanks the same key for the
// same reason). Cleared back out, not left blank, on a later switch
// to Claude, so Claude's own normal key resolution isn't permanently
// short-circuited by a leftover empty override.
func offerProviderSettings(r *bufio.Reader, currentUpstream string) (upstream string, envSet map[string]string, envRemove []string) {
	upstream, envSet, envRemove, _ = offerProviderSettingsFor(r, currentUpstream, clientClaudeCode)
	return upstream, envSet, envRemove
}

// offerProviderSettingsFor is offerProviderSettings for a given client.
// plan is set when z.ai was picked. For a client other than Claude Code
// the Claude Code env vars are still returned but only applied when
// Claude Code is set up, and "manual" asks only for the upstream URL.
func offerProviderSettingsFor(r *bufio.Reader, currentUpstream string, client clientChoice) (upstream string, envSet map[string]string, envRemove []string, plan *zaiPlan) {
	fmt.Println("Which API is this engagement talking to?")
	switch client {
	case clientClaudeCode:
		fmt.Println("  1) Claude (Anthropic): uses whatever Claude Code is already signed in with")
	case clientOpenCode:
		fmt.Println("  1) Claude (Anthropic): needs an Anthropic API key for OpenCode (asked next)")
	case clientBoth:
		fmt.Println("  1) Claude (Anthropic): Claude Code uses its own sign-in; OpenCode needs an")
		fmt.Println("     Anthropic API key (asked next)")
	default:
		fmt.Println("  1) Claude (Anthropic): uses the Anthropic API key set in the agent")
	}
	fmt.Println("  2) z.ai")
	fmt.Println("  3) Manual / another provider: writes a placeholder skeleton to edit by hand")
	switch currentUpstream {
	case "":
		fmt.Println("  (currently: Claude)")
	case zaiUpstreamURL, zaiLegacyUpstreamURL:
		fmt.Println("  (currently: z.ai)")
	default:
		fmt.Printf("  (currently: %s)\n", currentUpstream)
	}
	// An answer that is not one of the choices is asked again, rather
	// than read as Claude: a mistyped "z" would otherwise send the
	// engagement to real Claude. End of input after one keeps the default,
	// as every other question does, and says so.
	var choice string
	for {
		fmt.Print("> ")
		line, err := r.ReadString('\n')
		choice = strings.TrimSpace(line)
		if choice == "" || choice == "1" || choice == "2" || choice == "3" {
			break
		}
		fmt.Printf("  %s is not 1, 2 or 3\n", echoAnswer(choice))
		if err != nil {
			fmt.Println("  no more input; using the default, Claude")
			choice = ""
			break
		}
	}
	switch choice {
	case "2":
		return offerZAISettings(r, client)
	case "3":
		if !client.claudeCode() {
			return offerUpstreamURLOnly(r, currentUpstream), nil, nil, nil
		}
		upstream, envSet, envRemove = offerManualProviderSettings(r, currentUpstream)
		return upstream, envSet, envRemove, nil
	default:
		return "", nil, providerEnvKeys, nil
	}
}

// offerUpstreamURLOnly asks for a manual provider's base URL when no
// Claude Code settings are written, so nothing else is needed. Blank
// keeps the current one.
func offerUpstreamURLOnly(r *bufio.Reader, currentUpstream string) string {
	fmt.Println("Enter the provider's base URL (blank to keep the current one):")
	for {
		fmt.Print("> ")
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if currentUpstream == "" {
				fmt.Println("no URL given; this engagement stays on real Claude until one is set with --upstream")
			}
			return currentUpstream
		}
		parsed, parseErr := url.Parse(line)
		if parseErr == nil && parsed.Scheme != "" && parsed.Host != "" {
			return strings.TrimRight(line, "/")
		}
		fmt.Println("that doesn't look like an absolute URL (needs a scheme and host); try again")
		if errors.Is(err, io.EOF) {
			return currentUpstream
		}
	}
}

// offerZAISettings prompts only for the one piece of information z.ai
// itself can't be known in advance (the operator's own API key) and
// hardcodes everything else from z.ai's own published configuration
// (see zaiUpstreamURL's doc comment).
func offerZAISettings(r *bufio.Reader, client clientChoice) (upstream string, envSet map[string]string, envRemove []string, plan *zaiPlan) {
	fmt.Printf("z.ai: using its published endpoint (%s) and model names\n", zaiUpstreamURL)
	fmt.Printf("(%s for the main model, %s for background tasks).\n", zaiPrimaryModelID(), zaiBackgroundModelID())
	fmt.Printf("NOTE: these model names were current on %s and z.ai changes them over time.\n", zaiModelsCheckedOn)
	fmt.Printf("Check %s and, if they differ, edit the model\n", zaiModelsDocsURL)
	fmt.Println("values in this folder's agent settings after the wizard finishes.")
	if client != clientClaudeCode {
		messages := client.openCode() && offerOpenCodeAPI(r)
		p := offerZAIPlan(r)
		p.messages = messages
		plan = &p
	}
	if client == clientOther {
		// Another agent keeps the key in its own settings.
		return zaiUpstreamURL, nil, nil, plan
	}
	if client == clientOpenCode {
		fmt.Println("Enter your z.ai API key, to save in this folder's opencode.json (blank to keep the")
		fmt.Println("one already there, or if OpenCode has it from `opencode auth login`):")
	} else {
		fmt.Printf("Enter your z.ai API key for %s (blank to keep this folder's existing one, if any):\n", clientNames(client))
	}
	fmt.Print("> ")
	token, _ := r.ReadString('\n')
	token = strings.TrimSpace(token)
	if token != "" {
		reportZAIKeyCheck(token, plan)
	}
	if plan != nil {
		plan.key = token
	}
	if !client.claudeCode() {
		return zaiUpstreamURL, nil, nil, plan
	}

	env := map[string]string{
		"ANTHROPIC_API_KEY":               "", // see offerProviderSettings' doc comment
		"API_TIMEOUT_MS":                  zaiAPITimeoutMS,
		"CLAUDE_CODE_AUTO_COMPACT_WINDOW": zaiAutoCompactWindow,
	}
	// providerEnvKeys as the removal baseline (not nil) so switching FROM
	// a different provider can't leave that provider's auth token, model
	// names, or performance vars behind; see offerProjectSettings' merge
	// logic: it deletes anything in this list not also present in env, so
	// a key both here and in env above is a no-op, and anything only here
	// gets cleanly cleared.
	remove := providerEnvKeys
	if token != "" {
		env["ANTHROPIC_AUTH_TOKEN"] = token
	} else {
		// ANTHROPIC_AUTH_TOKEN must stay out of the removal set here:
		// including it unconditionally would mean simply re-running the
		// wizard against an already-working z.ai setup (to add a
		// rules.json entry, say) and pressing Enter at this prompt (a
		// completely reasonable "I don't need to retype something
		// already set up" assumption) silently deletes the real,
		// working key with no warning. The engagement's next
		// `redactproxy` start would then send zero auth to z.ai and
		// every request would fail, for a reason nothing in the
		// wizard's own output points to. Leaving ANTHROPIC_AUTH_TOKEN
		// out of the removal set here means "no key typed" means "don't
		// touch it," not "clear it."
		fmt.Println("(no key entered, leaving this folder's existing ANTHROPIC_AUTH_TOKEN, if any, untouched)")
		remove = removeStrings(providerEnvKeys, "ANTHROPIC_AUTH_TOKEN")
	}
	for _, k := range providerPrimaryModelEnvKeys {
		env[k] = zaiPrimaryModel
	}
	for _, k := range providerBackgroundModelEnvKeys {
		env[k] = zaiBackgroundModel
	}
	return zaiUpstreamURL, env, remove, plan
}

// removeStrings returns a new slice with every element of exclude
// removed from all, preserving all's order. Used to carve one or two
// keys out of the shared providerEnvKeys removal baseline when a
// provider-settings function has a specific reason not to touch them
// this run; see offerZAISettings and offerManualInteractiveSettings for
// why "no new credential typed" means "leave the existing one alone,"
// not "clear it."
func removeStrings(all []string, exclude ...string) []string {
	skip := make(map[string]bool, len(exclude))
	for _, e := range exclude {
		skip[e] = true
	}
	out := make([]string, 0, len(all))
	for _, s := range all {
		if !skip[s] {
			out = append(out, s)
		}
	}
	return out
}

// offerManualProviderSettings is the escape hatch for any provider
// without hardcoded support like z.ai's: either walk through the same
// URL/token/model questions z.ai's config answers automatically (see
// offerManualInteractiveSettings), or, when that's more than the
// operator wants to deal with right now (the details aren't at hand,
// or they'd rather just see the shape of what's needed), fall back to a
// placeholder skeleton to fill in by hand later (see
// offerManualSkeletonSettings).
func offerManualProviderSettings(r *bufio.Reader, currentUpstream string) (upstream string, envSet map[string]string, envRemove []string) {
	fmt.Println("Manual / another provider.")
	if promptYesNo(r, "Enter its base URL, API key, and model names now?", true) {
		return offerManualInteractiveSettings(r, currentUpstream)
	}
	return offerManualSkeletonSettings()
}

// offerManualInteractiveSettings collects the same three things z.ai's
// hardcoded config supplies automatically (base URL, auth
// token/header, model name(s)) but from the operator directly rather
// than a known-good published source, so unlike offerZAISettings it
// validates the URL and asks rather than assumes which auth header
// applies (see offerProviderSettings' doc comment for why guessing that
// would be worse than asking).
func offerManualInteractiveSettings(r *bufio.Reader, currentUpstream string) (upstream string, envSet map[string]string, envRemove []string) {
	fmt.Println("Enter the provider's Anthropic-Messages-API-compatible base URL:")
	var providerURL string
	for {
		fmt.Print("> ")
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if errors.Is(err, io.EOF) {
				fmt.Println("no URL given; writing a placeholder skeleton instead")
				return offerManualSkeletonSettings()
			}
			fmt.Println("URL can't be empty")
			continue
		}
		parsed, parseErr := url.Parse(line)
		if parseErr != nil || parsed.Scheme == "" || parsed.Host == "" {
			fmt.Println("that doesn't look like an absolute URL (needs a scheme and host); try again")
			continue
		}
		providerURL = line
		break
	}

	fmt.Println("Enter this provider's API key/auth token (blank to keep this folder's existing one, if any):")
	fmt.Print("> ")
	token, _ := r.ReadString('\n')
	token = strings.TrimSpace(token)

	// See offerProviderSettings' doc comment for why the auth-header
	// choice is asked rather than assumed, and why the unused one is
	// blanked rather than left alone. With no token typed, this folder's
	// own are kept if they are this provider's, from an earlier run. Those
	// of another provider must not go to this one, and neither must an
	// ANTHROPIC_API_KEY set outside this folder, so it is always blanked
	// unless it holds the provider's key.
	env := map[string]string{}
	preserveAuthKeys := false
	if token != "" {
		if promptYesNo(r, "Send it as an 'Authorization: Bearer' header (ANTHROPIC_AUTH_TOKEN)? That's the common choice, and what z.ai uses. Answer No to send it as an 'X-Api-Key' header (ANTHROPIC_API_KEY) instead. Check your provider's own docs if you're not sure.", true) {
			env["ANTHROPIC_AUTH_TOKEN"] = token
			env["ANTHROPIC_API_KEY"] = ""
		} else {
			env["ANTHROPIC_API_KEY"] = token
			env["ANTHROPIC_AUTH_TOKEN"] = ""
		}
	} else if strings.TrimRight(providerURL, "/") == strings.TrimRight(currentUpstream, "/") {
		fmt.Println("(no token entered, keeping this folder's existing one)")
		preserveAuthKeys = true
		if existingClaudeEnv("ANTHROPIC_API_KEY") == "" {
			env["ANTHROPIC_API_KEY"] = ""
		}
	} else {
		fmt.Println("(no token entered: set ANTHROPIC_AUTH_TOKEN in .claude/settings.local.json before you start)")
		env["ANTHROPIC_API_KEY"] = ""
	}

	fmt.Println("Model name this provider expects, used for the main session model")
	fmt.Println("(blank to leave unset):")
	fmt.Print("> ")
	model, _ := r.ReadString('\n')
	model = strings.TrimSpace(model)
	if model != "" {
		for _, k := range providerPrimaryModelEnvKeys {
			env[k] = model
		}
		backgroundModel := model
		if promptYesNo(r, "Use a different model (a cheaper or faster one) for background tasks, the haiku alias and subagents?", false) {
			fmt.Println("Model name for background tasks/subagents (blank to reuse the one above):")
			fmt.Print("> ")
			line, _ := r.ReadString('\n')
			if line = strings.TrimSpace(line); line != "" {
				backgroundModel = line
			}
		}
		for _, k := range providerBackgroundModelEnvKeys {
			env[k] = backgroundModel
		}
	}

	// See offerZAISettings' matching comment: providerEnvKeys as the
	// removal baseline so switching from a different provider (or
	// leaving the model prompt blank here) can't leave that provider's
	// values behind. ANTHROPIC_AUTH_TOKEN/ANTHROPIC_API_KEY are excluded
	// from that baseline specifically when no new token was typed (see
	// preserveAuthKeys above); same reasoning as offerZAISettings.
	remove := providerEnvKeys
	if preserveAuthKeys {
		remove = removeStrings(providerEnvKeys, "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY")
	}
	return providerURL, env, remove
}

// offerManualSkeletonSettings writes a deliberately non-functional
// skeleton: a placeholder upstream URL that can't resolve to anything
// (so starting redactproxy without editing it first fails loudly,
// rather than silently talking to whatever REPLACE-ME.example.com
// happens to be) and placeholder env values marking exactly what needs
// filling in.
func offerManualSkeletonSettings() (upstream string, envSet map[string]string, envRemove []string) {
	fmt.Println("Writing a placeholder skeleton, not a working configuration. Before")
	fmt.Println("starting redactproxy, edit:")
	fmt.Println("  - this engagement's upstream.txt (currently a placeholder URL)")
	fmt.Println("  - .claude/settings.local.json's env block (currently REPLACE-ME")
	fmt.Println("    values) to match your provider's own base URL, auth token, and")
	fmt.Println("    model names")
	fmt.Println("See https://cspf-founder.github.io/redactproxy/providers.html")
	env := map[string]string{
		"ANTHROPIC_API_KEY":    "", // see offerProviderSettings' doc comment
		"ANTHROPIC_AUTH_TOKEN": manualValuePlaceholder,
	}
	for _, k := range providerPrimaryModelEnvKeys {
		env[k] = manualValuePlaceholder
	}
	for _, k := range providerBackgroundModelEnvKeys {
		env[k] = manualValuePlaceholder
	}
	// See offerZAISettings' matching comment.
	return manualUpstreamPlaceholder, env, providerEnvKeys
}

// toolDenyRules are Claude Code tools that bypass ANTHROPIC_BASE_URL
// entirely; see offerProjectSettings' doc comment for why each one is
// here. Package-level (not local to offerProjectSettings) so
// missingSecuritySettings in main.go checks against the exact same list
// the wizard writes, rather than a second copy that could drift.
var toolDenyRules = []string{"Artifact", "RemoteTrigger", "PushNotification", "SendUserFile"}

// quietEnvDefaults are env vars that disable telemetry, error reporting,
// and feedback/survey prompts; see offerProjectSettings' doc comment.
// Package-level for the same reason as toolDenyRules.
//
// CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC is a consolidated flag
// covering the same ground as the four named vars below (per
// code.claude.com/docs/en/data-usage, checked 2026-08-14) plus whatever
// else Anthropic later decides counts as "nonessential"; set alongside
// them, not instead of them, since an older Claude Code version might
// not recognize it yet and the four named vars are the more
// long-established mechanism. Setting an env var a given version
// doesn't recognize is a no-op, not an error, so there's no cost to
// carrying both.
var quietEnvDefaults = map[string]string{
	"DISABLE_TELEMETRY":                        "1",
	"DISABLE_ERROR_REPORTING":                  "1",
	"DISABLE_FEEDBACK_COMMAND":                 "1",
	"CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY":      "1",
	"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
}

// offerProjectSettings asks whether to configure this folder's Claude
// Code to point at the proxy automatically, via
// .claude/settings.local.json's "env" block, settings.local.json
// specifically (not settings.json), since that file is meant for
// personal, machine-local settings that should never end up committed
// or shared, which is exactly what a local proxy port is. If the file
// already exists, this merges in just what's needed rather than
// overwriting the file, and shows the user what's there and what will
// change before writing anything.
//
// Also adds a permissions.deny rule blocking Read access to
// debugLogPath (Claude Code's Read deny also covers Bash's
// cat/head/tail/sed on that path, verified against current docs, not
// assumed). debugLogPath may contain real client values once debug
// logging is enabled (see internal/debuglog), and the point of this rule
// is specifically to stop a session from ever loading it into context by
// accident (burning tokens on a file nobody asked it to read), not to
// prevent an operator who explicitly wants a session to analyze it from
// doing so (they can loosen this rule, or just point a separate
// unrestricted session at the file).
//
// Also sets disableRemoteControl: true. Claude Code already disables
// Remote Control on its own whenever ANTHROPIC_BASE_URL points somewhere
// other than api.anthropic.com (confirmed against current docs), so this
// is redundant with the ANTHROPIC_BASE_URL setting above under today's
// behavior; it's set explicitly anyway as a second, independent
// guarantee that doesn't depend on that auto-detection continuing to
// exist in a future Claude Code version, since Remote Control's session
// transcript (real messages, responses, tool activity) is exactly the
// kind of real client data this whole tool exists to keep off a channel
// that bypasses it.
//
// Also adds permissions.deny rules for tools that publish or transmit
// content to a hosted claude.ai URL (or similar) via a separate service
// call rather than a Messages API request; none of these go through
// ANTHROPIC_BASE_URL, so nothing this proxy does can redact content on
// those paths. A bare tool name in a deny rule removes the tool from
// Claude's context entirely rather than just prompting for permission
// each time, which matters here: a permission prompt can still be
// approved by habit, but a tool that was never offered can't leak
// anything. Artifact is a confirmed real leak path (a report published
// to claude.ai/code/artifacts, entirely unredacted); RemoteTrigger,
// PushNotification, and SendUserFile share the same Remote-Control-
// adjacent architecture and are denied for the same reason, as cheap
// defense-in-depth alongside disableRemoteControl below even though
// they're already unreachable once Remote Control itself is off.
//
// Also sets skipWebFetchPreflight: true; WebFetch's safety-check step
// sends the target hostname to Anthropic directly as a preflight, before
// the actual fetch; a domain being reconned is exactly the kind of
// value this tool exists to keep off any channel that bypasses
// tokenization, the same category of leak as Artifact's. Per
// code.claude.com/docs/en/data-usage (checked 2026-08-14), this check
// "runs regardless of which model provider you use", so for an
// engagement pointed at a non-Anthropic provider (see
// offerProviderSettings), leaving this off means the target hostname
// still goes straight to Anthropic, a third company not even otherwise
// in the loop for that engagement.
//
// Also sets a handful of env vars that disable telemetry, error
// reporting, and feedback/survey prompts. None of these are as high-
// stakes as the above (usage metrics and crash reports, not report
// content), but disabling them costs nothing functionally and is
// consistent with keeping every optional channel to Anthropic's
// non-proxied infrastructure closed by default for an engagement. Per
// the same data-usage doc, a plain custom ANTHROPIC_BASE_URL override
// (what every engagement here uses, Claude or otherwise) doesn't get
// these auto-disabled the way recognized integrations like Bedrock or
// Vertex do; it's treated as "Claude API" with telemetry/error-
// reporting/feedback defaulting ON, so this block is doing real
// suppression, not just redundant caution.
//
// providerEnv and removeEnvKeys carry the outcome of the wizard's
// separate "which provider?" prompt (see offerProviderSettings) into
// this same settings write: providerEnv's keys are set (a non-Claude
// provider's auth token and model overrides), removeEnvKeys' are
// deleted if present (cleanup when an engagement switches back to real
// Claude). Both are folded into the same preview/merge/write flow as
// everything else here, so a "this will:" listing always reflects
// every change this run makes in one place, not two separate prompts
// each rewriting the file. Every other setting in this function
// (routing, the deny rules, disableRemoteControl, skipWebFetchPreflight,
// the quiet env defaults) applies unconditionally regardless of which
// provider was chosen; they're Claude Code CLIENT behaviors (what the
// harness itself calls out to, independent of which API answers
// /v1/messages), not something the choice of upstream should gate.
func offerProjectSettings(r *bufio.Reader, cwd, listen, debugLogPath string, providerEnv map[string]string, removeEnvKeys []string) bool {
	return offerProjectSettingsAt(r, cwd, listen, "", debugLogPath, providerEnv, removeEnvKeys)
}

// offerProjectSettingsAt is offerProjectSettings with a path added to
// Claude Code's base URL, for an upstream that serves several APIs under
// one host (z.ai: zaiAnthropicPath).
func offerProjectSettingsAt(r *bufio.Reader, cwd, listen, basePath, debugLogPath string, providerEnv map[string]string, removeEnvKeys []string) bool {
	settingsPath := filepath.Join(cwd, ".claude", "settings.local.json")
	if !promptYesNo(r, fmt.Sprintf("Configure Claude Code in this folder to use the proxy automatically (writes %s)?", settingsPath), true) {
		return false
	}

	settings := map[string]any{}
	existed := false
	if data, err := os.ReadFile(settingsPath); err == nil {
		existed = true
		if err := json.Unmarshal(data, &settings); err != nil {
			fmt.Printf("%s already exists but isn't valid JSON (%v); leaving it untouched\n", settingsPath, err)
			return false
		}
		if settings == nil { // the file holds "null"
			fmt.Printf("%s already exists but isn't a JSON object; leaving it untouched\n", settingsPath)
			return false
		}
	} else if !os.IsNotExist(err) {
		fmt.Printf("could not read %s: %v\n", settingsPath, err)
		return false
	}

	env, _ := settings["env"].(map[string]any)
	if env == nil {
		env = map[string]any{}
	}
	prevURL, hadURL := env["ANTHROPIC_BASE_URL"]
	newURL := "http://" + listen + basePath

	debugLogDenyRule := fmt.Sprintf("Read(/%s)", filepath.ToSlash(debugLogPath)) // leading "/" doubled with the absolute path's own "/"; see permissions docs on // for filesystem-root-anchored paths
	denyList, _ := settings["permissions"].(map[string]any)
	if denyList == nil {
		denyList = map[string]any{}
	}
	existingDeny, _ := denyList["deny"].([]any)
	hasDenyRule := func(rule string) bool {
		for _, d := range existingDeny {
			if d == rule {
				return true
			}
		}
		return false
	}
	hasDebugLogDenyRule := hasDenyRule(debugLogDenyRule)
	missingToolDenyRules := make([]string, 0, len(toolDenyRules))
	for _, rule := range toolDenyRules {
		if !hasDenyRule(rule) {
			missingToolDenyRules = append(missingToolDenyRules, rule)
		}
	}

	prevRemoteControl, hadRemoteControl := settings["disableRemoteControl"]
	remoteControlAlready := hadRemoteControl && prevRemoteControl == true
	prevSkipPreflight, hadSkipPreflight := settings["skipWebFetchPreflight"]
	skipPreflightAlready := hadSkipPreflight && prevSkipPreflight == true

	var providerEnvChanges []string
	for k, v := range providerEnv {
		if prev, ok := env[k]; !ok || prev != v {
			providerEnvChanges = append(providerEnvChanges, k)
		}
	}
	slices.Sort(providerEnvChanges)
	var providerEnvRemovals []string
	for _, k := range removeEnvKeys {
		if _, ok := providerEnv[k]; ok {
			continue // being set fresh below, not actually removed
		}
		if _, ok := env[k]; ok {
			providerEnvRemovals = append(providerEnvRemovals, k)
		}
	}
	slices.Sort(providerEnvRemovals)

	if existed {
		fmt.Printf("\n%s already exists. Current content:\n", settingsPath)
		if pretty, err := json.MarshalIndent(settings, "  ", "  "); err == nil {
			fmt.Printf("  %s\n", pretty)
		}
		var changes []string
		if hadURL && prevURL != newURL {
			changes = append(changes, fmt.Sprintf("CHANGE env.ANTHROPIC_BASE_URL from %v to %q", prevURL, newURL))
		} else if !hadURL {
			changes = append(changes, fmt.Sprintf("ADD env.ANTHROPIC_BASE_URL = %q", newURL))
		}
		if !hasDebugLogDenyRule {
			changes = append(changes, fmt.Sprintf("ADD a permissions.deny rule keeping Claude Code from reading the debug log (%s)", debugLogDenyRule))
		}
		if len(missingToolDenyRules) > 0 {
			changes = append(changes, fmt.Sprintf("ADD permissions.deny rules blocking %s (bypass this proxy entirely, see this command's own doc comment)", strings.Join(missingToolDenyRules, ", ")))
		}
		if !remoteControlAlready {
			changes = append(changes, "SET disableRemoteControl = true")
		}
		if !skipPreflightAlready {
			changes = append(changes, "SET skipWebFetchPreflight = true (its safety check sends the target hostname to Anthropic directly, unredacted)")
		}
		var missingEnvDefaults []string
		for k := range quietEnvDefaults {
			if _, ok := env[k]; !ok {
				missingEnvDefaults = append(missingEnvDefaults, k)
			}
		}
		if len(missingEnvDefaults) > 0 {
			slices.Sort(missingEnvDefaults)
			changes = append(changes, fmt.Sprintf("ADD env vars disabling telemetry/error-reporting/feedback prompts (%s)", strings.Join(missingEnvDefaults, ", ")))
		}
		if len(providerEnvChanges) > 0 {
			changes = append(changes, fmt.Sprintf("SET provider env vars (%s), values not shown here", strings.Join(providerEnvChanges, ", ")))
		}
		if len(providerEnvRemovals) > 0 {
			changes = append(changes, fmt.Sprintf("REMOVE env vars from a previous non-Claude provider setup (%s)", strings.Join(providerEnvRemovals, ", ")))
		}
		if len(changes) == 0 {
			fmt.Println("Already configured as needed; no change needed.")
		} else {
			fmt.Println("This will:")
			for _, c := range changes {
				fmt.Println("  -", c)
			}
			fmt.Println("Everything else in the file stays as-is.")
		}
		if !promptYesNo(r, "Proceed?", true) {
			fmt.Println("left untouched")
			return false
		}
	}

	if !hasDebugLogDenyRule {
		existingDeny = append(existingDeny, debugLogDenyRule)
	}
	for _, rule := range missingToolDenyRules {
		existingDeny = append(existingDeny, rule)
	}
	denyList["deny"] = existingDeny
	settings["permissions"] = denyList
	settings["disableRemoteControl"] = true
	settings["skipWebFetchPreflight"] = true
	for k, v := range quietEnvDefaults {
		if _, ok := env[k]; !ok {
			env[k] = v
		}
	}
	for _, k := range removeEnvKeys {
		if _, ok := providerEnv[k]; !ok {
			delete(env, k)
		}
	}
	for k, v := range providerEnv {
		env[k] = v
	}
	env["ANTHROPIC_BASE_URL"] = newURL
	settings["env"] = env

	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		fmt.Printf("could not create %s: %v\n", filepath.Dir(settingsPath), err)
		return false
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		fmt.Printf("could not encode %s: %v\n", settingsPath, err)
		return false
	}
	data = append(data, '\n')
	// Written as a new file, so an existing one's wider mode (0664 from
	// an editor or a copy) does not survive with the API key in it.
	if err := writeFileAtomic(settingsPath, data, 0o600); err != nil {
		fmt.Printf("could not write %s: %v\n", settingsPath, err)
		return false
	}
	fmt.Printf("wrote %s\n", settingsPath)
	return true
}

// offerPromptReminder adds the reminder hook when the operator asked for
// it with --prompt-reminder, and otherwise asks, defaulting to no since
// the hook costs input on every prompt. There is nothing to add it to
// unless the settings file was just written, and nothing to ask when the
// hook is already there.
func offerPromptReminder(r *bufio.Reader, settingsPath string, wroteSettings, preAnswered bool) {
	if !wroteSettings {
		if preAnswered {
			fmt.Println("--prompt-reminder: skipped, because this folder's Claude Code settings were not written")
		}
		return
	}
	data, err := os.ReadFile(settingsPath)
	switch {
	case err != nil || !strings.Contains(string(data), promptReminderMarker) || preAnswered:
	case !strings.Contains(string(data), promptReminderText):
		// This tool's own hook, with an earlier version's text.
		if err := addPromptReminderHook(settingsPath); err != nil {
			fmt.Printf("could not update the reminder hook in %s: %v\n", settingsPath, err)
			return
		}
		fmt.Printf("updated the per-prompt reminder hook in %s\n", settingsPath)
		return
	default:
		fmt.Println("the per-prompt placeholder reminder is already set up in this folder, left unchanged")
		return
	}
	if !preAnswered {
		fmt.Println()
		fmt.Println("Optional: a per-prompt reminder. In a long session Claude can drift from the")
		fmt.Println("CLAUDE.md note (retyping a placeholder wrongly, commenting on fake IP ranges).")
		fmt.Println("This adds a one-line reminder of the rules to every prompt you send. It adds")
		fmt.Println("about 60 words to each prompt, and you can remove it from the settings later.")
		if !promptYesNo(r, "Add the per-prompt reminder?", false) {
			return
		}
	}
	if err := addPromptReminderHook(settingsPath); err != nil {
		fmt.Printf("could not add the reminder hook to %s: %v\n", settingsPath, err)
		return
	}
	fmt.Printf("added the per-prompt reminder hook to %s\n", settingsPath)
}

// promptReminderMarker identifies this tool's own hook entry, so adding
// it twice replaces it instead of stacking a second copy.
const promptReminderMarker = "[redactproxy]"

// promptReminderText is what the hook prints into the conversation on
// every prompt: the CLAUDE.md note's rules in one line. Deliberately
// free of quote characters, since it is embedded in a shell command, and
// of anything shaped like a real value.
const promptReminderText = promptReminderMarker + " Reminder: strings such as tok followed by hex, 198.18.x.x addresses, and FAKE or tok- prefixed keys are placeholders for real client values. Copy each one exactly as last seen, treat it as the real thing, and do not comment on, decode or try to recover what is behind it. Decode base64 inside the command; do not print it. Full rules: the redactproxy section of CLAUDE.md."

// addPromptReminderHook adds a UserPromptSubmit hook to the Claude Code
// settings file at path that echoes promptReminderText. Claude Code
// adds a UserPromptSubmit hook's output to the conversation, so the
// rules are restated next to every new prompt instead of only once at
// the top, which is where a long session loses them. Opt-in: it costs
// tokens on every turn. Other hooks in the file are left as they are.
func addPromptReminderHook(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	settings := map[string]any{}
	if err := json.Unmarshal(data, &settings); err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	if settings == nil { // the file holds "null"
		return errors.New("not a JSON object")
	}
	hooks, _ := settings["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	entries, _ := hooks["UserPromptSubmit"].([]any)
	kept := make([]any, 0, len(entries)+1)
	for _, entry := range entries {
		if raw, err := json.Marshal(entry); err == nil && strings.Contains(string(raw), promptReminderMarker) {
			continue // an earlier copy of this hook; replaced below
		}
		kept = append(kept, entry)
	}
	kept = append(kept, map[string]any{
		"hooks": []any{map[string]any{
			"type":    "command",
			"command": "echo '" + promptReminderText + "'",
		}},
	})
	hooks["UserPromptSubmit"] = kept
	settings["hooks"] = hooks

	out, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(out, '\n'), 0o600)
}

// promptForEngagement interactively resolves the engagement name when
// neither --engagement nor this folder's marker had an answer: lists
// engagements already known under dataDir so the operator can pick one
// by number (working the same client from a second folder, say), or
// just type a brand-new name. If a TYPED name happens to already match
// an existing one (not picked by number, which is already an
// unambiguous, deliberate choice), this confirms before proceeding:
// unlike picking by number, a coincidental name collision while typing
// is exactly the kind of accidental-reuse case with no other signal to
// catch it, e.g. two different clients ending up sharing one token
// store because someone forgot they'd already used "xyz-example-corp" before.
func promptForEngagement(r *bufio.Reader, dataDir string) (string, error) {
	existing, err := listExistingEngagements(dataDir)
	if err != nil {
		return "", err
	}
	if len(existing) > 0 {
		fmt.Println("Existing engagements:")
		for i, name := range existing {
			fmt.Printf("  %d) %s\n", i+1, name)
		}
		fmt.Println("Enter a number to use one of these, or type a new engagement name:")
	} else {
		fmt.Println("No existing engagements found. Enter a name for this one:")
	}
	for {
		fmt.Print("> ")
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if errors.Is(err, io.EOF) {
				return "", fmt.Errorf("no engagement name given")
			}
			fmt.Println("engagement name can't be empty")
			continue
		}
		if n, convErr := strconv.Atoi(line); convErr == nil {
			if n >= 1 && n <= len(existing) {
				return existing[n-1], nil
			}
			fmt.Printf("no engagement #%d in the list above\n", n)
			continue
		}
		if slices.Contains(existing, line) && !promptYesNo(r, fmt.Sprintf("%q already exists as an engagement. Reuse it, sharing its rules and tokens with whatever else uses that name?", line), false) {
			fmt.Println("enter a different name, or a number from the list above")
			continue
		}
		if !validEngagementNameRe.MatchString(line) {
			fmt.Printf("%q isn't a valid engagement name; 1-64 characters, letters/digits/underscore/hyphen only (no \".\", \"/\", or \"\\\")\n", line)
			continue
		}
		return line, nil
	}
}

// promptYesNo asks a yes/no question, defaulting to defaultYes on a bare
// Enter or EOF. Anything that isn't a recognized y/yes/n/no asks again:
// treating it as either answer could be the unsafe one, since for some
// questions (such as "Block video?") no is the answer that lowers
// protection.
func promptYesNo(r *bufio.Reader, question string, defaultYes bool) bool {
	hint := "[Y/n]"
	if !defaultYes {
		hint = "[y/N]"
	}
	for {
		fmt.Printf("%s %s ", question, hint)
		line, err := r.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case lower == "y" || lower == "yes":
			return true
		case lower == "n" || lower == "no":
			return false
		case lower == "" || err != nil:
			return defaultYes
		}
		fmt.Printf("  %s not recognized; answer y or n\n", echoAnswer(trimmed))
	}
}

// promptLines reads lines from r until a blank line or EOF, appending
// each non-empty one to *entries as a literal (non-regex) block entry
// with the given note. isDomain marks every entry from this prompt as a
// domain (see Entry.IsDomain and runWizard's own call sites).
// confirmShortValue asks before hiding one or two characters everywhere.
func confirmShortValue(r *bufio.Reader, value string) bool {
	fmt.Println(shortValueWarning(value))
	return promptYesNo(r, "Add it anyway?", false)
}

func promptLines(r *bufio.Reader, prompt, note string, isDomain bool, entries *[]rules.Entry) int {
	fmt.Println(prompt)
	n := 0
	for {
		fmt.Print("> ")
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if isDomain && line != "" {
			domain, derr := cleanDomain(line)
			if derr != nil {
				fmt.Println(derr)
				if errors.Is(err, io.EOF) {
					break
				}
				continue
			}
			if domain != line {
				fmt.Printf("taking it as %q\n", domain)
			} else if isPlainName(domain) {
				fmt.Printf("%q is no domain; it is blocked as that exact text\n", domain)
			}
			line = domain
		}
		if line != "" && isShortValue(line) && (err != nil || !confirmShortValue(r, line)) {
			fmt.Println("not added")
		} else if line != "" {
			*entries = append(*entries, rules.Entry{Value: line, Note: note, IsDomain: isDomain})
			n++
		}
		if line == "" || errors.Is(err, io.EOF) {
			break
		}
	}
	fmt.Println()
	return n
}

// clientLabel is the label of the customer's names; see rules.Entry.Label.
const clientLabel = "client"

// dropUnfitLabels takes the label from each of entries whose value it would
// give away ("Client Services Ltd"), and from all if a block entry hides it.
func dropUnfitLabels(entries, existing []rules.Entry) {
	all := append(append([]rules.Entry(nil), existing...), entries...)
	for i, e := range entries {
		if e.Label != "" && (rules.CheckLabel(e.Label, e) != nil || slices.ContainsFunc(all, func(o rules.Entry) bool { return rules.LabelMatches(e.Label, o) })) {
			entries[i].Label = ""
		}
	}
}

// markerNote says whether the folder's marker holds engagement, which it does
// not if it could not be written.
func markerNote(engagement string) string {
	name, ok, err := engagementFromMarker()
	switch {
	case err == nil && ok && name == engagement:
		return fmt.Sprintf("(this folder now remembers engagement %s, so there's no need to pass --engagement again from here)", engagement)
	case err == nil && ok:
		return fmt.Sprintf("WARNING: this folder still remembers engagement %q, since %s could not be written. Pass --engagement %s to every command here, or the rules you just added do not apply", name, engagementMarkerFile, engagement)
	}
	return fmt.Sprintf("WARNING: %s could not be written, so this folder does not remember its engagement. Pass --engagement %s to every command here", engagementMarkerFile, engagement)
}

// addNewBlockEntries appends entries to cfg's block list, skipping a
// value already there (from an earlier run of the wizard, or typed twice
// now), and returns how many it added.
func addNewBlockEntries(out io.Writer, cfg *rules.Config, entries []rules.Entry) int {
	added := 0
	for _, e := range entries {
		if _, found := rules.FindEntry(cfg.Block, e.Value); found {
			sayf(out, "%q is already in the block list, not added again\n", e.Value)
			continue
		}
		// As `rules block` does: an allow entry wins, so the name would
		// still be sent.
		if allowed, found := rules.FindEntry(cfg.Allow, e.Value); found {
			sayf(out, "NOT added: %q has an allow entry (%s), which wins over a block entry, so it would still be sent.\nTo block it: redactproxy rules remove %q, then redactproxy rules block %q\n",
				e.Value, describeConflicting(allowed), e.Value, e.Value)
			continue
		}
		cfg.Block = append(cfg.Block, e)
		added++
	}
	return added
}

// withOptions is a command with the options it needs to reach this
// engagement and this proxy.
func withOptions(command, listen, dataDir string) string {
	if listen != defaultListenAddr {
		command += " --listen " + listen
	}
	if dataDir != "" {
		command += " --data-dir " + shellWord(dataDir)
	}
	return command
}

// shellWord is s as it can be typed in a shell.
func shellWord(s string) string {
	if strings.ContainsAny(s, " \t'\"$&;|<>()*?`\\") {
		return strconv.Quote(s)
	}
	return s
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// providerName names an upstream in a message.
func providerName(upstream string) string {
	switch upstream {
	case "":
		return "Claude (api.anthropic.com)"
	case zaiUpstreamURL, zaiLegacyUpstreamURL:
		return "z.ai"
	}
	return upstream
}

// checkProviderSwitch looks, before anything is written, at what a change
// of provider would break in this folder, and reports whether to stop. One
// proxy talks to one provider, for every agent that uses it.
func checkProviderSwitch(r *bufio.Reader, cwd, listen, rerun, current, upstream string, client clientChoice) (stop bool) {
	if upstream == current || upstream == zaiUpstreamURL && current == zaiLegacyUpstreamURL {
		return false
	}
	other := ""
	if !client.claudeCode() && claudeSettingsThroughProxy(cwd, listen) && !claudeSettingsFit(cwd, upstream) {
		other = "Claude Code"
	} else if !client.openCode() && openCodeThroughProxy(cwd, listen) && !openCodeFits(r, cwd, listen, upstream) {
		other = "OpenCode"
	}
	if other != "" {
		fmt.Println()
		fmt.Printf("NOT switched: %s in this folder uses this proxy too, and is set up for %s.\n", other, providerName(current))
		fmt.Printf("One proxy talks to one provider, so its requests would go to %s as well.\n", providerName(upstream))
		fmt.Printf("Run `%s` again and answer 3) Both, or use another folder and\n", rerun)
		fmt.Println("engagement for one of them. No agent was changed.")
		return true
	}
	if client.openCode() && upstream == zaiUpstreamURL && openCodeHoldsAnthropicKey(cwd, listen) {
		fmt.Println()
		fmt.Println("opencode.json holds an Anthropic API key. Switching OpenCode to z.ai removes it, and")
		fmt.Println("no copy is kept.")
		if !promptYesNo(r, "Remove it and switch?", false) {
			fmt.Println("NOT switched. No agent was changed.")
			return true
		}
	}
	return false
}

// saveUpstreamAfterAgents saves the new upstream, unless an agent that was
// not updated in this run still goes through this proxy and does not fit
// the new provider. Switching then would send that agent's key for the old
// provider to the new one (a z.ai key to Anthropic, say), so the old
// upstream is kept and the user told.
func saveUpstreamAfterAgents(upstreamPath, current, upstream, cwd, listen, rerun string, claudeNotWritten, openCodeNotWritten bool) (switched bool, err error) {
	if upstream == current {
		return false, nil
	}
	var stale []string
	if claudeNotWritten && claudeSettingsThroughProxy(cwd, listen) && !claudeSettingsFit(cwd, upstream) {
		stale = append(stale, filepath.Join(cwd, ".claude", "settings.local.json"))
	}
	if openCodeNotWritten && openCodeThroughProxy(cwd, listen) && !openCodeFits(nil, cwd, listen, upstream) {
		stale = append(stale, openCodeFile(cwd))
	}
	if len(stale) > 0 {
		is := "is"
		if len(stale) > 1 {
			is = "are"
		}
		fmt.Println()
		fmt.Printf("NOT switched yet: the proxy keeps forwarding to %s. %s %s still\n", providerName(current), strings.Join(stale, " and "), is)
		fmt.Println("set up for that provider, and its key would go to the new one. Update the settings, by")
		fmt.Printf("hand where the wizard printed the values, and run `%s` again to switch.\n", rerun)
		return false, nil
	}
	if err := writePersistedUpstream(upstreamPath, upstream); err != nil {
		return false, fmt.Errorf("save %s: %w", upstreamPath, err)
	}
	return true, nil
}

// claudeSettingsFit reports whether cwd's Claude Code settings are for
// upstream as they are. For a provider entered by hand there is no telling.
func claudeSettingsFit(cwd, upstream string) bool {
	data, err := os.ReadFile(filepath.Join(cwd, ".claude", "settings.local.json"))
	var s struct {
		Env map[string]any `json:"env"`
	}
	if err != nil || json.Unmarshal(data, &s) != nil {
		return false
	}
	base, _ := s.Env["ANTHROPIC_BASE_URL"].(string)
	u, err := url.Parse(base)
	if err != nil || strings.TrimRight(u.Path, "/") != claudeBasePathFor(upstream) {
		return false
	}
	token, _ := s.Env["ANTHROPIC_AUTH_TOKEN"].(string)
	switch upstream {
	case "":
		return token == ""
	case zaiUpstreamURL:
		return token != ""
	}
	return false
}

// existingClaudeEnv returns an environment value of this folder's Claude
// Code settings, or "".
func existingClaudeEnv(name string) string {
	data, err := os.ReadFile(filepath.Join(".claude", "settings.local.json"))
	var s struct {
		Env map[string]any `json:"env"`
	}
	if err != nil || json.Unmarshal(data, &s) != nil {
		return ""
	}
	v, _ := s.Env[name].(string)
	return v
}

// claudeSettingsThroughProxy reports whether cwd's Claude Code settings
// send Claude Code's requests to this proxy at listen.
func claudeSettingsThroughProxy(cwd, listen string) bool {
	data, err := os.ReadFile(filepath.Join(cwd, ".claude", "settings.local.json"))
	if err != nil {
		return false
	}
	var s struct {
		Env map[string]any `json:"env"`
	}
	if json.Unmarshal(data, &s) != nil {
		return false
	}
	u, _ := s.Env["ANTHROPIC_BASE_URL"].(string)
	return pointsAt(u, listen)
}

// echoAnswer quotes an answer the wizard did not recognize, to show it
// back, unless it is long enough to be a key pasted at the wrong prompt:
// that is not printed again.
func echoAnswer(s string) string {
	if len(s) > 12 {
		return "that answer"
	}
	return fmt.Sprintf("%q", s)
}
