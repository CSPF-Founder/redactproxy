# Other agents

Any coding agent that talks to its provider over the Anthropic Messages
API or the OpenAI Chat Completions API can go through redactproxy. The
wizard configures Claude Code and OpenCode itself. For anything else,
answer **4) Other** to the agent question and it prints the values to
enter by hand at the end:

```text
Setting up your agent: NOT done automatically. Enter these values in it by hand.
  Anthropic Messages format (Claude-style clients):
    base URL  http://127.0.0.1:8787/api/anthropic
  OpenAI Chat Completions format (OpenAI-style clients):
    base URL  http://127.0.0.1:8787/api/coding/paas/v4
  API key     your z.ai key, set in the agent as usual
  models      glm-5.4 (main), glm-5.3-flash (small/background)
  Make sure:
  - every model the agent uses goes through this base URL, including any small or
    background model for titles and summaries, so nothing goes around the proxy
  - session sharing, telemetry and cloud sync in the agent are off
  - a web search tool that runs on this machine is off, or used knowingly: it sends
    search text, with real values, straight to its search service, not through the proxy
  - it uses the Anthropic Messages or OpenAI Chat Completions API: requests to other
    OpenAI APIs (Responses, legacy Completions, Embeddings) are refused
  - with the Messages API, the system prompt is not redacted: prefer Chat
    Completions when the agent puts the working directory or project instructions there
```

That example is for z.ai with a Coding Plan key. For Claude it shows the
Messages base URL alone; for a provider entered by hand, see
[Providers and API formats](./providers.md#3-manual--another-provider).

The wizard doesn't know which file your agent reads as project
instructions, so it doesn't write the placeholder note for you. Put it
there with `redactproxy memory --write <file>`: `AGENTS.md` for most
agents.

## What to check in the agent

The "Make sure" list is the whole job. Each item is a path around the
proxy that only the agent's own settings can close:

- **Every model through the proxy.** Many agents use a second, cheaper
  model for titles, summaries or commit messages, built from the
  conversation. If it is set to another provider, that text goes there
  directly.
- **Sharing, telemetry and sync off.** A session shared to a web link,
  or synced to the vendor's cloud, carries the real values you saw on
  screen.
- **Web search off, or used knowingly.** A search tool that runs on your
  machine gets the real values back from the proxy, like every tool,
  and sends them to its search service.
- **A supported API.** Requests to any other API are refused rather than
  forwarded. Agents that only use the OpenAI Responses API, such as
  Codex CLI, are not supported.
- **Chat Completions where you can.** On the Messages API the proxy
  leaves the top-level system prompt untouched. If the agent puts the
  working directory or project instructions there and they hold sensitive
  data the proxy recognizes, the request is refused. See
  [Coverage and limits](./security/gaps.md#the-messages-api-system-prompt).

The proxy cannot see these settings, so it cannot warn about them the
way it does for Claude Code and OpenCode. Check them before you send
sensitive data.
