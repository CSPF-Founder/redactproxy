# Providers and API formats

redactproxy redacts two API formats:

- **Anthropic Messages** (`/v1/messages`, plus `count_tokens` and
  message batches): what Claude Code uses, and what OpenCode uses with
  Claude.
- **OpenAI Chat Completions** (any path ending in `/chat/completions`):
  what OpenCode uses with z.ai and most other providers.

A request is routed by its path. Any other request that carries a body
is refused with a `400` rather than forwarded, because the proxy cannot
know which of its fields hold text. That includes the other OpenAI APIs
(Responses, legacy Completions, Embeddings), which get a message naming
the API and pointing at Chat Completions instead:

```text
blocked by the local proxy: the OpenAI Responses API is not supported, so its
requests cannot be redacted. Use Chat Completions (/chat/completions) instead
```

A request with no body, such as Claude Code's connection check, has
nothing to redact and goes through.

`--upstream` takes the provider's base URL. It defaults to real Claude.
Each engagement remembers its own choice in `upstream.txt`, so different
client projects can run against different providers side by side.

## Choosing a provider

Re-run the wizard at any time and answer the provider question
differently to switch an engagement:

```text
Which API is this engagement talking to?
  1) Claude (Anthropic): uses whatever Claude Code is already signed in with
  2) z.ai
  3) Manual / another provider: writes a placeholder skeleton to edit by hand
  (currently: Claude)
```

Whichever you pick, the wizard clears out every Claude Code env var a
*different* provider choice would have set. Switching in any direction
cannot leave a previous provider's auth token, model name, or tuning
variable behind. Start a new conversation after a switch: the old one may
not work with the new provider.

Only three choices are offered, deliberately. Claude needs no input at
all, z.ai is a known and verified integration that can be configured
from one API key, and anything else gets a placeholder skeleton rather
than a guess. A wrong guess at which auth header some provider expects
fails silently rather than loudly, which is worse than asking you to
fill it in.

## 1. Claude

The default. For Claude Code, redactproxy never asks for an Anthropic
credential: whatever Claude Code is already signed in with, subscription
login or otherwise, reaches the upstream exactly as before, because
every header the agent sends is forwarded untouched. The proxy only ever needs to
know a URL.

Switching an engagement back to Claude removes `upstream.txt` entirely
rather than leaving an empty file behind.

OpenCode can't use a Claude subscription sign-in through the proxy, so
for OpenCode the wizard asks for an Anthropic API key and writes it into
`opencode.json`; see [Configuring OpenCode](./opencode.md#claude).

## 2. z.ai

The upstream is z.ai's bare host, `https://api.z.ai`, and each agent
reaches the API it uses through a path on the proxy's own address:

| Agent and API | Base URL the agent is given |
|---|---|
| Claude Code (Messages) | `http://127.0.0.1:8787/api/anthropic` |
| OpenCode on Messages | `http://127.0.0.1:8787/api/anthropic/v1` |
| OpenCode on Chat Completions, Coding Plan key | `http://127.0.0.1:8787/api/coding/paas/v4` |
| OpenCode on Chat Completions, standard key | `http://127.0.0.1:8787/api/paas/v4` |

So one proxy serves Claude Code and OpenCode in the same folder at once.

The wizard fills in z.ai's published models: `glm-5.4` for the main
model and `glm-5.3-flash` for background tasks. z.ai changes these over
time, so the wizard prints the date they were checked and where to look:

```text
NOTE: these model names were current on 2026-12-12 and z.ai changes them over time.
Check https://docs.z.ai/devpack/tool/claude and, if they differ, edit the model
values in this folder's agent settings after the wizard finishes.
```

### For Claude Code

The wizard asks for your z.ai key and writes Claude Code's env block:

| Setting | Value |
|---|---|
| `ANTHROPIC_BASE_URL` | `http://127.0.0.1:8787/api/anthropic` |
| `ANTHROPIC_AUTH_TOKEN` | your key (sent as a Bearer token) |
| `ANTHROPIC_MODEL`, `ANTHROPIC_DEFAULT_OPUS_MODEL`, `ANTHROPIC_DEFAULT_SONNET_MODEL` | `glm-5.4[1m]` |
| `ANTHROPIC_DEFAULT_HAIKU_MODEL` | `glm-5.3-flash[1m]` |
| `API_TIMEOUT_MS` | `3000000` |
| `CLAUDE_CODE_AUTO_COMPACT_WINDOW` | `1000000` |

The main model covers a fresh launch, `/model opus` and `/model sonnet`.
The background model covers the haiku alias and Claude Code's own
internal background calls. The `[1m]` suffix is Claude Code's own
marker for a 1M-token context window; it is not sent to z.ai.

When you type a key, the wizard checks it with one tiny request to z.ai
that carries no sensitive data, and warns if z.ai refuses it. Leaving the
key prompt blank means "don't touch the existing one", not "clear it".

A folder set up by an older redactproxy, whose upstream is
`https://api.z.ai/api/anthropic`, keeps working. Re-running the wizard
moves it to the bare host and updates `ANTHROPIC_BASE_URL` to match.

### For OpenCode

The wizard also asks which API OpenCode should use and which kind of
z.ai key you have, and writes `opencode.json`. See
[Configuring OpenCode](./opencode.md).

## 3. Manual / another provider

**For Claude Code**, there are two paths. Answer yes to enter the
details now, and the wizard asks for the base URL (validated as
absolute), the API key, which auth header to send it in, and the model
names. Answer no and it writes a deliberately non-functional skeleton
for you to edit:

- `upstream.txt` gets `https://REPLACE-ME.example.com`
- `.claude/settings.local.json` gets `REPLACE-ME` env values

Non-functional on purpose. Until you edit `upstream.txt`, the proxy
refuses to start and names the file to change.

**For OpenCode or another agent**, the wizard asks only for the base URL
and prints what to set in the agent:

```text
  base URL    http://127.0.0.1:8787, followed by the same path you would add to https://llm.example.net/v1
  API key     your provider's key, set in the agent as usual
```

The proxy puts each request's path after the upstream URL, upstream
path included. With the upstream `https://llm.example.net/v1`, an agent
whose base URL would have been `https://llm.example.net/v1` gets
`http://127.0.0.1:8787`, and its call to `/chat/completions` reaches
`https://llm.example.net/v1/chat/completions`.

Adding another fully-supported provider like z.ai is a code change, not
a config option. See CONTRIBUTING.md's "Adding a provider".

## Why `ANTHROPIC_API_KEY` gets blanked

Picking z.ai or manual sets `ANTHROPIC_API_KEY` to an empty string in
Claude Code's env block.

Every header the agent sends is forwarded untouched. So if you, your shell, or
your user-level Claude settings already have a **real Anthropic API
key** set, and this folder's `ANTHROPIC_BASE_URL` now points at a third
party, that real Anthropic credential would go out as a header on every
request the proxy forwards, straight to that third party.

Blanking the key overrides any inherited value for this project only.
Switching back to Claude clears the override out rather than leaving it
blank, so Claude's own key resolution isn't permanently short-circuited.

The same reasoning is behind `enabled_providers` in `opencode.json`:
only the proxied provider can be used, whatever other credentials
OpenCode can find.

## Overriding per run

```bash
redactproxy --upstream https://api.z.ai
```

An explicit `--upstream` wins over the persisted value for that run
only, the same "CLI flag is a this-run override" convention `--disable`
follows.

The URL must be absolute and must use `http` or `https`. A typo like
`htps://` is caught at startup rather than surfacing later as a generic
"request to provider failed" the first time the agent sends something.

## What redactproxy stores

`upstream.txt` holds the bare base URL and never a credential. The
provider's key is the agent's concern: it is sent as a header the agent
already attaches, forwarded through untouched. It lives in
`.claude/settings.local.json` for Claude Code, and in `opencode.json` or
OpenCode's own key store for OpenCode. Both files sit in the engagement
folder, so keep them out of version control.
