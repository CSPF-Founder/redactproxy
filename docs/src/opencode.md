# Configuring OpenCode

[OpenCode](https://opencode.ai) talks to its provider over the OpenAI
Chat Completions API or the Anthropic Messages API, and redactproxy
handles both. The wizard sets up OpenCode for z.ai and for Claude. For
any other provider it prints the values to enter by hand (see
[Other providers](#other-providers) below).

As with Claude Code, two things matter: pointing OpenCode at the proxy,
and closing the paths that never go through the proxy at all. The
wizard writes both into the folder's `opencode.json`. This page explains
what it wrote and why, so you can audit it or do it by hand.

## What the wizard asks

Answer **2) OpenCode** (or **3) Both**) to the agent question:

```text
Which coding agent will you run in this folder?
  1) Claude Code
  2) OpenCode
  3) Both
  4) Other: the wizard prints the values to set by hand at the end
> 2
```

The attachments and images questions follow, then two more for video and
audio, which OpenCode can send and Claude Code can't:

```text
Video and audio can't be redacted either. Claude Code can't send them; OpenCode
and other agents on the Chat Completions API can.
Block video? [Y/n]
Block audio (recordings and voice clips)? [Y/n]
```

Then pick z.ai as the provider. Two more questions follow:

```text
Which API should OpenCode use with z.ai?
  1) OpenAI Chat Completions (recommended)
  2) Anthropic Messages
> 1
Which kind of z.ai API key do you have?
  1) Coding Plan key
  2) Standard API key (pay-as-you-go)
> 1
```

**Choose Chat Completions.** It is what OpenCode's own z.ai providers
use, and it is the one where the proxy scans OpenCode's system prompt.
On the Messages API that prompt, with the working directory and the
whole `AGENTS.md`, is checked but not rewritten, so a request is refused
if the proxy finds sensitive data in it; see
[The Messages API leaves the system prompt alone](#the-messages-api-leaves-the-system-prompt-alone).

**Pick the kind of key you actually have.** z.ai gives Coding Plan keys
their own endpoint. A Coding Plan key sent to the pay-as-you-go endpoint
is billed to your account balance instead of the plan, and z.ai answers
it normally, so nothing at request time shows the mistake.

The wizard then asks for the key, and finally whether to allow web
search (below).

## Where the key goes

You have two choices:

- **Type it at the wizard's key prompt.** It is written into the
  provider's `options.apiKey` in `opencode.json`, a file readable only
  by you. Keep that file out of version control.
- **Leave the prompt blank and run `opencode auth login`**, picking
  "Z.AI Coding Plan" or "Z.AI" to match your key kind. OpenCode keeps
  the key in its own store, and `opencode.json` holds none.

A blank answer on a later run keeps whatever key is already there. A key
saved for the other key kind is not carried over, because each kind has
its own endpoint and billing; the wizard says so when it drops one.

## The file the wizard writes

For a Coding Plan key on Chat Completions, with the key in OpenCode's
own store:

```json
{
  "enabled_providers": [
    "zai-coding-plan"
  ],
  "model": "zai-coding-plan/glm-5.4",
  "provider": {
    "zai-coding-plan": {
      "options": {
        "baseURL": "http://127.0.0.1:8787/api/coding/paas/v4"
      }
    }
  },
  "share": "disabled",
  "small_model": "zai-coding-plan/glm-5.3-flash",
  "websearch": false
}
```

With a standard key the provider is `zai` and the path is
`/api/paas/v4`. For the Messages API the same provider gets
`"npm": "@ai-sdk/anthropic"` and the base URL
`http://127.0.0.1:8787/api/anthropic/v1`.

The provider id is OpenCode's own (from its model catalog), so a key
saved with `opencode auth login` applies to it, and so does everything
else OpenCode knows about those models.

If `opencode.json` already exists, the wizard lists what it will set and
asks before writing. It sets only the keys shown above and keeps
everything else, except an Anthropic key saved for Claude when you switch
to z.ai: that is removed after you confirm. It does not touch an `opencode.jsonc`: it prints the
values for you to add by hand instead.

Each entry closes a specific path around the proxy.

### `enabled_providers`

Only the provider that goes through the proxy is enabled. Without this,
any other provider OpenCode has credentials for (from `opencode auth
login`, or an environment variable such as `ANTHROPIC_API_KEY`) can be
chosen with `/model`, and its requests go straight to that provider.

### `model` and `small_model`

Both name the proxied provider. OpenCode uses the small model for
session titles and summaries, which are built from the conversation. If
`small_model` is left unset, OpenCode picks one itself, possibly from
another provider.

### `share`

OpenCode can publish a session to a public link on opencode.ai, with the
real values you saw on screen. `"disabled"` turns that off.

### `websearch`

The wizard asks:

```text
Allow OpenCode's web search? It sends search text, with real client values,
straight to a search service (Exa, Tavily, ...), not through this proxy [y/N]
```

OpenCode's web search tool runs on your machine. The model writes the
query with placeholders, the proxy restores the real values in the tool
call as it does for every tool, and OpenCode sends the real query to the
search service. Leave it off unless you need it and know what you will
search for. If you allow it, the wizard leaves `websearch` out of
`opencode.json`, so OpenCode's own default applies.

## The startup check

When the proxy starts in a folder with an OpenCode config, it checks it
and warns about anything that lets requests go around the proxy:

```text
WARNING: this folder's OpenCode can send data around this proxy. Run
`redactproxy wizard` here to fix that, or set in opencode.json by hand:
  - "share": "disabled"
  - "enabled_providers": ["zai-coding-plan"] (only providers that go through this proxy)
  - "small_model": a model of "zai-coding-plan"
```

It also prints a note when web search is on, and a warning when the
folder's OpenCode uses the Messages API. The check reads `opencode.json`
and `opencode.jsonc`, comments and all, in this folder, in the folders
above it up to the repository's root, and in their `.opencode` folders,
which win, as they do for OpenCode. It knows the key names of OpenCode 1
and 2. Your user-level config is not read. If a file cannot be read, the proxy names it and says the OpenCode checks
were skipped.

## The Messages API leaves the system prompt alone

On the Messages API the system prompt travels in its own top-level
field, and redactproxy never changes that field. For Claude Code it holds
Claude Code's own fixed prompt, which is left exactly as Claude Code
sent it.

OpenCode puts more there: the working directory and the whole
`AGENTS.md` (and any other instruction files you configured). On the
Messages API the proxy does not redact any of that. It checks it, and
refuses a request whose system prompt holds something it would redact, so
a blocked company name in `AGENTS.md` or the folder path stops OpenCode
with an error until you remove it. To send such requests anyway, start
the proxy with `--allow-unscanned-system`. On Chat Completions the system
prompt is an ordinary message and is redacted like everything else.

So the wizard recommends Chat Completions and warns when you choose the
Messages API, and the proxy warns at startup in a folder whose OpenCode
uses it. OpenCode's Claude provider uses the Messages API; with
Claude the warning says to keep company names out of `AGENTS.md`
and the folder path instead. See
[Coverage and limits](./security/gaps.md#the-messages-api-system-prompt).

## The AGENTS.md note

For OpenCode the wizard offers the placeholder note in `AGENTS.md`, the
file OpenCode reads for project instructions, instead of `CLAUDE.md`:

```bash
redactproxy memory --write ./AGENTS.md
```

The note is the same one Claude Code gets, and everything in
[the CLAUDE.md note](./claude-code.md#the-claudemd-note) applies. Put it
in the engagement folder's `AGENTS.md`, not the user-level
`~/.config/opencode/AGENTS.md`, which loads for every OpenCode session on
the machine.

On the Messages API this file is part of the system prompt. OpenCode's
request is refused if the proxy finds sensitive data there, so keep company
names out of it.

## Starting OpenCode

```bash
redactproxy      # terminal 1
opencode         # terminal 2, in the same folder
```

OpenCode reads `opencode.json` from the folder it starts in, so start it
from the engagement folder.

## What the proxy does not cover

- **OpenCode's own files.** Sessions are stored on your machine with the
  real values you saw, the same as Claude Code's transcripts.
- **Anything OpenCode does that is not a model request.** Web search is
  covered above. OpenCode also checks for updates and downloads its
  model catalog; neither carries the conversation.
- **The debug log.** Claude Code gets a deny rule that keeps it from
  reading `debug.log`; OpenCode has no equivalent setting the wizard
  writes. The log lives outside the project folder by default, which is
  what keeps a session from finding it.

## Claude

OpenCode can't use a Claude subscription sign-in through the proxy: it
needs an **Anthropic API key** (`sk-ant-...`, from the Anthropic
Console). Answer **1) Claude** and the wizard asks for it:

```text
Which API is this engagement talking to?
  1) Claude (Anthropic): needs an Anthropic API key for OpenCode (asked next)
  2) z.ai
  3) Manual / another provider: writes a placeholder skeleton to edit by hand
> 1
...
OpenCode can't use a Claude subscription sign-in through this proxy: it needs an
Anthropic API key (sk-ant-..., from console.anthropic.com). Enter it, to save in
this folder's opencode.json (blank to keep the one already there):
>
```

It then writes `opencode.json` with OpenCode's own `anthropic` provider
pointed at the proxy (`http://127.0.0.1:8787/v1`), your key in its
options, `claude-opus-5-5` as the model and `claude-haiku-5-5` for
titles and summaries, with the same lockdown as for z.ai: only that
provider enabled, sharing off, and web search off unless you allow it.
The file is readable by you only; keep it out of version control. Edit
`model` and `small_model` to use other Claude models.

Claude has only the Messages API, so
[the system prompt gap](#the-messages-api-leaves-the-system-prompt-alone) applies:
keep company names out of `AGENTS.md` and out of the folder path.

## Other providers

For a provider you enter by hand, the wizard prints the values to set
yourself:

```text
Setting up OpenCode: NOT done automatically for this provider. Enter these values by hand.
  base URL    http://127.0.0.1:8787, followed by the same path you would add to https://llm.example.com
  API key     your provider's key, set in the agent as usual
  Make sure:
  - every model the agent uses goes through this base URL, including any small or
    background model for titles and summaries, so nothing goes around the proxy
  - session sharing, telemetry and cloud sync in the agent are off
  ...
```

Set `enabled_providers`, `model`, `small_model`, `share` and `websearch`
as above, with your provider in place of z.ai.

## Running both agents in one folder

Answer **3) Both** and the wizard writes `.claude/settings.local.json`
and offers both `CLAUDE.md` and `AGENTS.md`. It writes `opencode.json`
too with z.ai or Claude; for a provider you enter by hand it prints the
OpenCode values instead, as above. With Claude, Claude Code keeps its
own sign-in and OpenCode gets the API key you enter. One
proxy serves both agents, since they share the engagement and its
placeholders. With z.ai, Claude Code uses z.ai's Anthropic endpoint and
OpenCode the API you chose. The wizard asks for the key once, "for
Claude Code and OpenCode", and uses it for both.
