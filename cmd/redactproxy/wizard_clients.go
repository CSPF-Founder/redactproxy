package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// clientChoice is the coding agent the operator runs in this folder. The
// proxy itself serves every client the same way; the choice only decides
// which client config files the wizard writes.
type clientChoice int

const (
	clientClaudeCode clientChoice = iota
	clientOpenCode
	clientBoth
	clientOther
)

func (c clientChoice) claudeCode() bool { return c == clientClaudeCode || c == clientBoth }
func (c clientChoice) openCode() bool   { return c == clientOpenCode || c == clientBoth }

// offerClientChoice asks which coding agent runs in this folder. Claude
// Code is the default, since every engagement set up before this question
// existed is a Claude Code one.
func offerClientChoice(r *bufio.Reader) clientChoice {
	fmt.Println("Which coding agent will you run in this folder?")
	fmt.Println("  1) Claude Code")
	fmt.Println("  2) OpenCode")
	fmt.Println("  3) Both")
	fmt.Println("  4) Other: the wizard prints the values to set by hand at the end")
	fmt.Print("> ")
	line, _ := r.ReadString('\n')
	switch choice := strings.TrimSpace(line); choice {
	case "", "1":
		return clientClaudeCode
	case "2":
		return clientOpenCode
	case "3":
		return clientBoth
	case "4":
		return clientOther
	default:
		fmt.Printf("  %s not recognized as 1, 2, 3 or 4; using Claude Code\n", echoAnswer(choice))
		return clientClaudeCode
	}
}

// z.ai serves each API under its own path below one host, so the proxy's
// upstream is the bare host and each client's base URL carries the path
// (docs.z.ai/devpack/tool/others, checked 2026-12-12). One upstream then
// serves Claude Code and OpenCode at the same time.
const (
	zaiAnthropicPath = "/api/anthropic"
	zaiCodingPath    = "/api/coding/paas/v4"
	zaiGeneralPath   = "/api/paas/v4"
	// zaiLegacyUpstreamURL is the upstream earlier versions of the wizard
	// saved for z.ai, with Claude Code's base URL left at the bare listen
	// address. It still works and is left alone until the wizard runs
	// again; see migrateLegacyZAIClaudeBaseURL.
	zaiLegacyUpstreamURL = "https://api.z.ai/api/anthropic"
	// OpenCode's own provider ids for z.ai (its models.dev catalog).
	openCodeZAICodingProvider  = "zai-coding-plan"
	openCodeZAIGeneralProvider = "zai"
	// openCodeAnthropicSDK replaces a z.ai provider's OpenAI-format SDK
	// for the Messages API. The provider id stays the catalog's, so a key
	// saved with `opencode auth login` serves both APIs (checked live
	// with OpenCode 2.0.29, 2026-12-12).
	openCodeAnthropicSDK = "@ai-sdk/anthropic"
	// openCodeOldMessagesProvider is the separate provider an unreleased
	// version of the wizard wrote for the Messages API; removed on rerun.
	openCodeOldMessagesProvider = "zai-anthropic"
)

// zaiPlan says which z.ai API OpenCode uses and, for Chat Completions,
// which of z.ai's OpenAI-format endpoints a key belongs on.
// z.ai issues two kinds of key: Coding Plan keys, made on the Coding Plan
// page, and standard API keys for pay-as-you-go. Its docs give the Coding
// Plan its own endpoint. A call to the pay-as-you-go endpoint is billed
// to the account balance even with a Coding Plan key, and z.ai answers it
// normally, so nothing at request time shows the mistake (checked against
// a billing export, 2026-12-12). Its Anthropic endpoint is the same for
// both; with messages set, coding still picks the provider id the key
// is saved under.
type zaiPlan struct {
	coding   bool
	messages bool
	// key is the z.ai key typed in the wizard, written to opencode.json;
	// empty keeps the one already there, or none, in which case OpenCode
	// uses the key saved with `opencode auth login`.
	key string
	// claudeKey is the z.ai key already in this folder's Claude Code
	// settings, used for OpenCode when none is typed and opencode.json
	// has none.
	claudeKey string
}

// openCodeLoginStep says what to pick in `opencode auth login` so the key
// is stored under the provider opencode.json names.
func (p zaiPlan) openCodeLoginStep() string {
	if p.coding {
		return `pick "Z.AI Coding Plan"`
	}
	return `pick "Z.AI"`
}

func (p zaiPlan) chatPath() string {
	if p.coding {
		return zaiCodingPath
	}
	return zaiGeneralPath
}

func (p zaiPlan) openCodeProvider() string {
	if p.coding {
		return openCodeZAICodingProvider
	}
	return openCodeZAIGeneralProvider
}

// clientNames names the agents the wizard sets up, for its prompts.
func clientNames(c clientChoice) string {
	switch c {
	case clientOpenCode:
		return "OpenCode"
	case clientBoth:
		return "Claude Code and OpenCode"
	default:
		return "Claude Code"
	}
}

// offerOpenCodeAPI asks which API OpenCode should use with z.ai. Chat
// Completions is the default and recommended: it is what OpenCode's own
// z.ai providers use. The Anthropic Messages API is the one Claude Code
// uses; for OpenCode the same z.ai provider is switched to the Anthropic
// SDK in opencode.json.
func offerOpenCodeAPI(r *bufio.Reader) (messages bool) {
	fmt.Println("Which API should OpenCode use with z.ai?")
	fmt.Println("  1) OpenAI Chat Completions (recommended)")
	fmt.Println("  2) Anthropic Messages")
	fmt.Print("> ")
	line, _ := r.ReadString('\n')
	switch choice := strings.TrimSpace(line); choice {
	case "", "1":
		return false
	case "2":
		printMessagesSystemWarning("OpenCode")
		return true
	default:
		fmt.Printf("  %s not recognized as 1 or 2; using Chat Completions\n", echoAnswer(choice))
		return false
	}
}

// printMessagesSystemWarning warns that the Messages API's top-level
// system field is not redacted. The proxy only checks it: for Claude
// Code it holds only Claude Code's own fixed prompt, which is left exactly
// as sent. Another agent can put the working directory and its project
// instructions there; OpenCode puts both, with the whole AGENTS.md.
func printMessagesSystemWarning(agent string) {
	fmt.Printf("WARNING: with the Messages API, %s's system prompt is checked but not\n", agent)
	fmt.Println("rewritten. OpenCode puts the working directory and the whole AGENTS.md there, so")
	fmt.Println("a company name in either gets the request refused (or sent, if the proxy runs with")
	fmt.Println("--allow-unscanned-system). On Chat Completions it is redacted like everything else.")
}

// offerZAIPlan asks which kind of z.ai key will be used, as z.ai's own
// key pages name them. A Coding Plan key is the default: it is what z.ai
// sells for coding agents.
func offerZAIPlan(r *bufio.Reader) zaiPlan {
	fmt.Println("Which kind of z.ai API key do you have?")
	fmt.Println("  1) Coding Plan key")
	fmt.Println("  2) Standard API key (pay-as-you-go)")
	fmt.Print("> ")
	line, _ := r.ReadString('\n')
	switch choice := strings.TrimSpace(line); choice {
	case "", "1":
		return zaiPlan{coding: true}
	case "2":
		return zaiPlan{coding: false}
	default:
		fmt.Printf("  %s not recognized as 1 or 2; using a Coding Plan key\n", echoAnswer(choice))
		return zaiPlan{coding: true}
	}
}

// zaiAPIBase is where checkZAIKey sends its test request; a variable so
// tests can point it at a local server.
var zaiAPIBase = zaiUpstreamURL

// zaiKeyCheck is checkZAIKey, swappable in tests so they never reach z.ai.
var zaiKeyCheck = checkZAIKey

// checkZAIKey sends one tiny request with key to z.ai, straight to z.ai
// and not through the proxy: it carries no client data. With a plan it
// uses that plan's OpenAI-format endpoint, so a key that cannot be used
// there (no plan, no balance: z.ai's error 1113) is caught now rather
// than on the first real request. Without one (Claude Code only) it uses
// the Anthropic endpoint, as Claude Code will. It cannot tell a Coding
// Plan key sent to the pay-as-you-go endpoint, which z.ai accepts.
func checkZAIKey(key string, plan *zaiPlan) error {
	if plan != nil && plan.messages {
		plan = nil // the Anthropic endpoint, the same for every key
	}
	url := zaiAPIBase + zaiAnthropicPath + "/v1/messages"
	if plan != nil {
		url = zaiAPIBase + plan.chatPath() + "/chat/completions"
	}
	body := `{"model":"` + zaiBackgroundModelID() + `","max_tokens":1,"messages":[{"role":"user","content":"ok"}]}`
	rq, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return err
	}
	rq.Header.Set("Authorization", "Bearer "+key)
	if plan == nil {
		rq.Header.Set("anthropic-version", "2023-06-01")
	}
	rq.Header.Set("Content-Type", "application/json")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(rq.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("could not reach z.ai: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	// The OpenAI-format endpoints send a z.ai code (such as 1113), the
	// Anthropic one an error type.
	var e struct {
		Error struct {
			Code    any    `json:"code"`
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && e.Error.Message != "" {
		if e.Error.Code != nil {
			return fmt.Errorf("z.ai answered HTTP %d, error %v: %s", resp.StatusCode, e.Error.Code, e.Error.Message)
		}
		return fmt.Errorf("z.ai answered HTTP %d: %s", resp.StatusCode, e.Error.Message)
	}
	return fmt.Errorf("z.ai answered HTTP %d", resp.StatusCode)
}

// reportZAIKeyCheck runs the key check and prints the outcome. A failure
// is a warning, not a stop: the key may be fine and z.ai briefly down.
func reportZAIKeyCheck(key string, plan *zaiPlan) {
	fmt.Println("checking the key with one tiny request to z.ai (no sensitive data)...")
	if err := zaiKeyCheck(key, plan); err != nil {
		fmt.Printf("WARNING: the key check failed: %v\n", err)
		if plan != nil && !plan.messages {
			fmt.Println("Check the key, and that it is the kind of key you picked.")
		}
		return
	}
	fmt.Println("the key works")
}

func zaiPrimaryModelID() string    { return strings.TrimSuffix(zaiPrimaryModel, "[1m]") }
func zaiBackgroundModelID() string { return strings.TrimSuffix(zaiBackgroundModel, "[1m]") }

// offerOpenCodeSettings writes opencode.json in cwd so OpenCode in this
// folder talks to z.ai through the proxy; see writeOpenCodeConfig.
func offerOpenCodeSettings(r *bufio.Reader, cwd, listen string, plan zaiPlan) (wrote, keySaved bool) {
	provider := plan.openCodeProvider()
	return writeOpenCodeConfig(r, cwd, openCodeSpec{
		listen:       listen,
		provider:     provider,
		baseURL:      plan.openCodeBaseURL(listen),
		anthropicSDK: plan.messages,
		model:        provider + "/" + zaiPrimaryModelID(),
		smallModel:   provider + "/" + zaiBackgroundModelID(),
		key:          plan.key,
		fallbackKey:  plan.claudeKey,
		keyName:      "z.ai",
		// The other z.ai provider ids, and an Anthropic provider written
		// for this proxy, would point at the wrong API once it forwards
		// to z.ai.
		drop:     []string{openCodeZAICodingProvider, openCodeZAIGeneralProvider, openCodeOldMessagesProvider, openCodeAnthropicProvider},
		zaiKinds: true,
		printValues: func() {
			printOpenCodeValues(plan, provider, plan.openCodeBaseURL(listen))
		},
	})
}

// Anthropic in OpenCode: its catalog's provider id and the models the
// wizard sets (models.dev, checked 2026-12-19). OpenCode cannot use a
// Claude subscription sign-in through this proxy, so it needs an API key.
const (
	openCodeAnthropicProvider = "anthropic"
	openCodeClaudeModel       = "claude-opus-5-5"
	openCodeClaudeSmallModel  = "claude-haiku-5-5"
	openCodeClaudeModelsOn    = "2026-12-19"
)

// offerOpenCodeClaudeSettings writes opencode.json in cwd so OpenCode in
// this folder talks to Anthropic through the proxy with the API key
// given; see writeOpenCodeConfig. A blank key keeps the one already there.
func offerOpenCodeClaudeSettings(r *bufio.Reader, cwd, listen, key string) (wrote, keySaved bool) {
	p := openCodeAnthropicProvider
	baseURL := "http://" + listen + "/v1"
	return writeOpenCodeConfig(r, cwd, openCodeSpec{
		listen:     listen,
		provider:   p,
		baseURL:    baseURL,
		model:      p + "/" + openCodeClaudeModel,
		smallModel: p + "/" + openCodeClaudeSmallModel,
		key:        key,
		keyName:    "Anthropic",
		// z.ai's providers would send z.ai's format to a proxy that now
		// forwards to Anthropic.
		drop: []string{openCodeZAICodingProvider, openCodeZAIGeneralProvider, openCodeOldMessagesProvider},
		printValues: func() {
			fmt.Printf("  \"provider\": {\"%s\": {\"options\": {\"baseURL\": \"%s\", \"apiKey\": \"<your Anthropic API key>\"}}},\n", p, baseURL)
			fmt.Printf("  \"model\": \"%s/%s\",\n", p, openCodeClaudeModel)
			fmt.Printf("  \"small_model\": \"%s/%s\",\n", p, openCodeClaudeSmallModel)
			fmt.Printf("  \"enabled_providers\": [\"%s\"],\n", p)
			fmt.Println("  \"share\": \"disabled\",")
			fmt.Println("  \"websearch\": false")
		},
	})
}

// offerAnthropicKey asks for the Anthropic API key OpenCode uses. Blank,
// or the end of input, keeps the one already in opencode.json.
func offerAnthropicKey(r *bufio.Reader) string {
	fmt.Println("OpenCode can't use a Claude subscription sign-in through this proxy: it needs an")
	fmt.Println("Anthropic API key (sk-ant-..., from console.anthropic.com). Enter it, to save in")
	fmt.Println("this folder's opencode.json (blank to keep the one already there):")
	for {
		fmt.Print("> ")
		line, err := r.ReadString('\n')
		key := strings.TrimSpace(line)
		if key == "" || strings.HasPrefix(key, "sk-ant-") {
			return key
		}
		fmt.Println("  that doesn't look like an Anthropic API key (they start with sk-ant-); try again")
		if err != nil {
			fmt.Println("  no more input; keeping the key already there, if any")
			return ""
		}
	}
}

// printOpenCodeClaudeNotes tells the user what the Claude setup for
// OpenCode leaves to them.
func printOpenCodeClaudeNotes() {
	fmt.Printf("OpenCode will use %s, and %s for titles and summaries.\n", openCodeClaudeModel, openCodeClaudeSmallModel)
	fmt.Printf("NOTE: these model names were current on %s; edit model and small_model in\n", openCodeClaudeModelsOn)
	fmt.Println("opencode.json to use others.")
	fmt.Println("WARNING: with Claude, OpenCode uses the Messages API, whose system prompt is")
	fmt.Println("checked but not rewritten. OpenCode puts the working directory and the whole")
	fmt.Println("AGENTS.md there, so keep company names out of both: a request with one is refused")
	fmt.Println("(or sent, if the proxy runs with --allow-unscanned-system).")
}

// openCodeSpec is what writeOpenCodeConfig writes for one provider.
type openCodeSpec struct {
	listen            string
	provider, baseURL string
	// anthropicSDK sets the provider's SDK to the Anthropic one (z.ai on
	// the Messages API); otherwise an SDK this wizard set is removed.
	anthropicSDK      bool
	model, smallModel string
	// key is written when set; fallbackKey only when opencode.json has
	// none.
	key, fallbackKey string
	keyName          string
	// drop lists the other provider ids this wizard writes; any of them
	// whose base URL is this proxy is removed.
	drop []string
	// zaiKinds notes a key dropped with another z.ai provider: it was
	// saved for the other kind of z.ai key.
	zaiKinds    bool
	printValues func()
}

// writeOpenCodeConfig writes opencode.json in cwd so OpenCode in this
// folder talks to spec's provider through the proxy: the provider's base
// URL points at the proxy, both the main and the small model (OpenCode's
// titles and summaries) are that provider's, only that provider is
// enabled so no request can go to another provider around the proxy, and
// session sharing (which uploads a session to opencode.ai) is off. An
// existing opencode.json is merged, keeping every other setting. A file
// that is not plain JSON (opencode.jsonc, or comments) is left alone and
// the values printed.
func writeOpenCodeConfig(r *bufio.Reader, cwd string, spec openCodeSpec) (wrote, keySaved bool) {
	path := filepath.Join(cwd, "opencode.json")
	provider := spec.provider
	// Checked before asking: the wizard does not write next to an
	// opencode.jsonc, so offering to write opencode.json would mislead.
	if _, err := os.Stat(filepath.Join(cwd, "opencode.jsonc")); err == nil {
		fmt.Println("this folder has an opencode.jsonc, left untouched; add these settings to it by hand:")
		spec.printValues()
		return false, false
	}
	if !promptYesNo(r, fmt.Sprintf("Configure OpenCode in this folder to use the proxy (writes %s)?", path), true) {
		return false, false
	}
	cfg := map[string]any{}
	existed := false
	if data, err := os.ReadFile(path); err == nil {
		existed = true
		if err := json.Unmarshal(data, &cfg); err != nil {
			fmt.Printf("%s isn't plain JSON (%v); left untouched. Add these settings by hand:\n", path, err)
			spec.printValues()
			return false, false
		}
		if cfg == nil { // the file holds "null"
			fmt.Printf("%s isn't a JSON object; left untouched. Add these settings by hand:\n", path)
			spec.printValues()
			return false, false
		}
	} else if !os.IsNotExist(err) {
		fmt.Printf("could not read %s: %v\n", path, err)
		return false, false
	}
	providers, _ := cfg["provider"].(map[string]any)
	if providers == nil {
		providers = map[string]any{}
	}
	// A key saved under another provider is not reused: for z.ai, a
	// Coding Plan key on the standard endpoint is billed to the account
	// balance, not the plan.
	droppedKeyFrom := ""
	for _, other := range spec.drop {
		if other == provider {
			continue
		}
		v, ok := providers[other]
		if !ok {
			continue
		}
		e, _ := v.(map[string]any)
		o, _ := e["options"].(map[string]any)
		// The z.ai ids are this wizard's whatever their base URL or shape;
		// an anthropic entry is only removed when it points at this proxy.
		if other == openCodeAnthropicProvider {
			if u, _ := o["baseURL"].(string); !pointsAt(u, spec.listen) {
				continue
			}
		} else if k, ok := o["apiKey"].(string); ok && k != "" {
			// Only a z.ai key is reported as dropped: the NOTE below is
			// about the other kind of z.ai key.
			droppedKeyFrom = other
		}
		delete(providers, other)
	}
	entry, _ := providers[provider].(map[string]any)
	if entry == nil {
		entry = map[string]any{}
	}
	options, _ := entry["options"].(map[string]any)
	if options == nil {
		options = map[string]any{}
	}
	options["baseURL"] = spec.baseURL
	// The Messages API keeps the catalog provider and swaps its SDK.
	if spec.anthropicSDK {
		entry["npm"] = openCodeAnthropicSDK
	} else if entry["npm"] == openCodeAnthropicSDK {
		delete(entry, "npm")
	}
	// The key goes in the provider's options, as Claude Code's goes in
	// its settings.local.json; the file is written readable by its owner
	// only. A blank answer keeps the key already there.
	if spec.key != "" {
		options["apiKey"] = spec.key
	} else if k, _ := options["apiKey"].(string); k == "" {
		if spec.fallbackKey != "" {
			options["apiKey"] = spec.fallbackKey
		} else if droppedKeyFrom != "" && spec.zaiKinds {
			fmt.Printf("NOTE: the key saved under %q was not reused for %q: it was saved for the\n", droppedKeyFrom, provider)
			fmt.Println("other kind of z.ai key, and each kind has its own endpoint and billing.")
			fmt.Println("Rerun the wizard and enter the key, or save it with `opencode auth login`.")
		}
	}
	entry["options"] = options
	providers[provider] = entry
	cfg["provider"] = providers
	cfg["model"] = spec.model
	cfg["small_model"] = spec.smallModel
	cfg["enabled_providers"] = []string{provider}
	cfg["share"] = "disabled"
	// OpenCode's websearch tool runs on this machine and sends the search
	// text to a search service (Exa, Tavily, ...), not through the
	// proxy, with the real values the proxy restored in the model's tool
	// call. Off unless the operator allows it.
	if promptYesNo(r, "Allow OpenCode's web search? It sends search text, with real, sensitive values,\nstraight to a search service (Exa, Tavily, ...), not through this proxy", false) {
		if cfg["websearch"] == false {
			delete(cfg, "websearch")
		}
	} else {
		cfg["websearch"] = false
	}
	if existed {
		fmt.Printf("%s exists; this sets provider.%s (base URL and key), model, small_model,\n", path, provider)
		fmt.Println("enabled_providers, share and websearch, and keeps everything else.")
		if !promptYesNo(r, "Proceed?", true) {
			fmt.Println("left untouched")
			return false, false
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		fmt.Printf("could not build %s: %v\n", path, err)
		return false, false
	}
	if err := writeFileAtomic(path, buf.Bytes(), 0o600); err != nil {
		fmt.Printf("could not write %s: %v\n", path, err)
		return false, false
	}
	search := "web search off"
	if cfg["websearch"] != false {
		search = "web search allowed"
	}
	fmt.Printf("wrote %s (provider %s through http://%s, sharing off, %s)\n", path, provider, spec.listen, search)
	for _, name := range openCodeConfigFiles {
		if _, err := os.Stat(filepath.Join(cwd, ".opencode", name)); err == nil {
			fmt.Printf("NOTE: OpenCode also reads %s, which wins over this file.\n", filepath.Join(cwd, ".opencode", name))
			fmt.Println("Make sure it sets no provider, model or sharing of its own; the proxy checks at startup.")
		}
	}
	_, keySaved = options["apiKey"]
	if keySaved {
		fmt.Printf("%s holds your %s key: keep it out of version control.\n", path, spec.keyName)
	}
	return true, keySaved
}

func (p zaiPlan) openCodeBaseURL(listen string) string {
	if p.messages {
		return "http://" + listen + zaiAnthropicPath + "/v1"
	}
	return "http://" + listen + p.chatPath()
}

func printOpenCodeValues(plan zaiPlan, provider, baseURL string) {
	if plan.messages {
		fmt.Printf("  \"provider\": {\"%s\": {\"npm\": \"%s\", \"options\": {\"baseURL\": \"%s\", \"apiKey\": \"<your z.ai key>\"}}},\n", provider, openCodeAnthropicSDK, baseURL)
	} else {
		fmt.Printf("  \"provider\": {\"%s\": {\"options\": {\"baseURL\": \"%s\", \"apiKey\": \"<your z.ai key>\"}}},\n", provider, baseURL)
	}
	fmt.Printf("  \"model\": \"%s/%s\",\n", provider, zaiPrimaryModelID())
	fmt.Printf("  \"small_model\": \"%s/%s\",\n", provider, zaiBackgroundModelID())
	fmt.Printf("  \"enabled_providers\": [\"%s\"],\n", provider)
	fmt.Println("  \"share\": \"disabled\",")
	fmt.Println("  \"websearch\": false")
}

// writeFileAtomic writes data to a temporary file beside path and renames
// it into place, so an interrupted write never leaves a half-written
// config behind.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	// A link stays one: the file it leads to is written.
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// migrateLegacyZAIClaudeBaseURL keeps an older z.ai folder's Claude Code
// working when its upstream moves from zaiLegacyUpstreamURL to the bare
// host: the base URL there was the bare listen address, which must now
// carry the Anthropic path. Called when the wizard did not set Claude
// Code up itself this run (the folder now set up for OpenCode or another
// agent only). Only that one value is changed, and only when it is
// exactly the old form.
func migrateLegacyZAIClaudeBaseURL(cwd, listen string) {
	path := filepath.Join(cwd, ".claude", "settings.local.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	settings := map[string]any{}
	if json.Unmarshal(data, &settings) != nil {
		return
	}
	env, _ := settings["env"].(map[string]any)
	if env == nil || env["ANTHROPIC_BASE_URL"] != "http://"+listen {
		return
	}
	env["ANTHROPIC_BASE_URL"] = "http://" + listen + zaiAnthropicPath
	out, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return
	}
	if err := writeFileAtomic(path, append(out, '\n'), 0o600); err != nil {
		fmt.Printf("WARNING: could not update %s: %v\n", path, err)
		fmt.Printf("Set env.ANTHROPIC_BASE_URL there to http://%s%s, or Claude Code here will stop working.\n", listen, zaiAnthropicPath)
		return
	}
	fmt.Printf("updated env.ANTHROPIC_BASE_URL in %s to http://%s%s, to match the new upstream\n", path, listen, zaiAnthropicPath)
}

// openCodeFile is the config file OpenCode has in cwd.
func openCodeFile(cwd string) string {
	for _, sub := range []string{"", ".opencode"} {
		for _, name := range openCodeConfigFiles {
			if path := filepath.Join(cwd, sub, name); fileExists(path) {
				return path
			}
		}
	}
	return "OpenCode's config"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// openCodeFits reports whether the providers in cwd's OpenCode config that
// go through this proxy are for upstream. Under a provider entered by hand
// an entry called "anthropic" may be the old one or the new one; r, if it
// is not nil, asks.
func openCodeFits(r *bufio.Reader, cwd, listen, upstream string) bool {
	data, _ := openCodeConfigAt(cwd)
	providers, _ := openCodeProviders(data)
	for id, p := range providers {
		if !pointsAt(p.baseURL, listen) {
			continue
		}
		isZAI := id == openCodeZAICodingProvider || id == openCodeZAIGeneralProvider || id == openCodeOldMessagesProvider
		isClaude := !isZAI && (id == openCodeAnthropicProvider || p.npm == openCodeAnthropicSDK)
		switch upstream {
		case "":
			if !isClaude {
				return false
			}
		case zaiUpstreamURL:
			if !isZAI {
				return false
			}
		default:
			if isZAI || id == openCodeAnthropicProvider && (r == nil || !promptYesNo(r, fmt.Sprintf("Is %q in %s already set up for %s?", id, openCodeFile(cwd), upstream), false)) {
				return false
			}
		}
	}
	return true
}

// openCodeHoldsAnthropicKey reports whether cwd's opencode.json has an
// Anthropic key that writeOpenCodeConfig would remove with its provider.
func openCodeHoldsAnthropicKey(cwd, listen string) bool {
	data, err := os.ReadFile(filepath.Join(cwd, "opencode.json"))
	var cfg struct {
		Provider map[string]struct {
			Options struct {
				BaseURL string `json:"baseURL"`
				APIKey  string `json:"apiKey"`
			} `json:"options"`
		} `json:"provider"`
	}
	if err != nil || json.Unmarshal(data, &cfg) != nil || fileExists(filepath.Join(cwd, "opencode.jsonc")) {
		return false
	}
	o := cfg.Provider[openCodeAnthropicProvider].Options
	return o.APIKey != "" && pointsAt(o.BaseURL, listen)
}

// openCodeThroughProxy reports whether cwd's OpenCode config has any
// provider pointing at this proxy at listen.
func openCodeThroughProxy(cwd, listen string) bool {
	data, _ := openCodeConfigAt(cwd)
	if data == nil {
		return false
	}
	var cfg struct {
		Provider map[string]struct {
			Options struct {
				BaseURL string `json:"baseURL"`
			} `json:"options"`
		} `json:"provider"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return false
	}
	for _, p := range cfg.Provider {
		if pointsAt(p.Options.BaseURL, listen) {
			return true
		}
	}
	return false
}

// existingClaudeKey returns the ANTHROPIC_AUTH_TOKEN in cwd's Claude
// Code settings, or "".
func existingClaudeKey(cwd string) string {
	data, err := os.ReadFile(filepath.Join(cwd, ".claude", "settings.local.json"))
	if err != nil {
		return ""
	}
	var s struct {
		Env map[string]any `json:"env"`
	}
	if json.Unmarshal(data, &s) != nil {
		return ""
	}
	k, _ := s.Env["ANTHROPIC_AUTH_TOKEN"].(string)
	return k
}

// printManualClientGuide is shown at the end of the wizard for a client
// it does not configure: the values to enter in that client by hand.
// upstream is the saved upstream ("" for Anthropic), plan is set for z.ai.
func printManualClientGuide(c clientChoice, listen, upstream string, plan *zaiPlan) {
	fmt.Println()
	if c == clientOther {
		fmt.Println("Setting up your agent: NOT done automatically. Enter these values in it by hand.")
	} else {
		fmt.Println("Setting up OpenCode: NOT done automatically for this provider. Enter these values by hand.")
	}
	switch {
	case plan != nil:
		fmt.Println("  Anthropic Messages format (Claude-style clients):")
		fmt.Printf("    base URL  http://%s%s\n", listen, zaiAnthropicPath)
		fmt.Println("  OpenAI Chat Completions format (OpenAI-style clients):")
		fmt.Printf("    base URL  http://%s%s\n", listen, plan.chatPath())
		fmt.Println("  API key     your z.ai key, set in the agent as usual")
		fmt.Printf("  models      %s (main), %s (small/background)\n", zaiPrimaryModelID(), zaiBackgroundModelID())
	case upstream == "":
		fmt.Println("  Anthropic Messages format:")
		fmt.Printf("    base URL  http://%s\n", listen)
		fmt.Println("  API key     your Anthropic key, set in the agent as usual")
	default:
		fmt.Printf("  base URL    http://%s, followed by the same path you would add to %s\n", listen, upstream)
		fmt.Println("  API key     your provider's key, set in the agent as usual")
	}
	fmt.Println("  Make sure:")
	fmt.Println("  - every model the agent uses goes through this base URL, including any small or")
	fmt.Println("    background model for titles and summaries, so nothing goes around the proxy")
	fmt.Println("  - session sharing, telemetry and cloud sync in the agent are off")
	fmt.Println("  - a web search tool that runs on this machine is off, or used knowingly: it sends")
	fmt.Println("    search text, with real values, straight to its search service, not through the proxy")
	fmt.Println("  - it uses the Anthropic Messages or OpenAI Chat Completions API: requests to other")
	fmt.Println("    OpenAI APIs (Responses, legacy Completions, Embeddings) are refused")
	fmt.Println("  - with the Messages API, the system prompt is not redacted: prefer Chat")
	fmt.Println("    Completions when the agent puts the working directory or project instructions there")
}
