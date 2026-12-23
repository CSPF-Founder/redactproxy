# Your first engagement

This walks through setting up one engagement end to end, for Claude
Code, OpenCode, or both. It assumes `redactproxy` is on your `PATH`; see
[Install](./install.md) if it isn't.

## Pick a folder

Work in one folder per client project. Everything below is per-folder:
the engagement marker, the agent's settings, the placeholder note.

> [!WARNING]
> **Name the folder after an engagement code, not the client.** Claude
> Code puts a name built from its working directory into the system
> prompt of every request, and OpenCode on the Messages API puts the full
> path there. It is checked but not rewritten. With Claude Code the proxy
> warns you and sends it; other agents are refused if client data is
> found. So with Claude Code a folder called `acme-bank-pentest` sends
> "acme bank" to the model, whatever your rules say. See
> [Coverage and limits](./security/gaps.md#your-folder-name).

```bash
mkdir ~/engagements/eng-2026-014
cd ~/engagements/eng-2026-014
```

## Run the wizard

```bash
redactproxy wizard --engagement eng-2026-014
```

The wizard is a normal, separate invocation of the binary. It doesn't
need a running proxy, and you can re-run it at any time, including
mid-session against an engagement whose proxy is already up.

### 1. Customer name variations

Names have no detectable shape, so nothing finds them automatically.
This is where you list them: the legal name, the trading name,
abbreviations, product names, internal codenames. One per line, blank
line to move on.

```text
Customer name variations (legal name, abbreviations, product names, one per line, blank line to move on):
> XYZCorp
> XYZ Corporation
>
```

These become case-insensitive **substring** matches, so `XYZCorp`
also catches `XYZCorporation`. `XYZ_Corporation` and `XYZ-Corporation`
are matched by `XYZ Corporation`; for the form written as one word, the
wizard asks after the domains.

### 2. Domains

```text
Domains, also the internal Active Directory one, such as acme.corp (one per line, blank line to finish):
> xyzcorp-fixture.internal
>
```

Give the base domain only: no `www.`, no subdomain. Everything else
resolves from it automatically, so one entry covers subdomains, email
addresses at that domain, and URLs. Entries from this prompt get the
structure-preserving domain treatment described in
[Rules](./rules.md#blocking-a-domain), the same as
`rules block --domain`.

The wizard then offers the other forms of what you typed: a multi-word
name as one word, and the name inside a domain, which otherwise stays
readable in places such as `acmecorp.sharepoint.com`, a bucket name or a
login:

```text
Other forms of these names. An entry also matches inside longer words.
Also hide "AcmeCorp" wherever it appears? [Y/n]
```

For a short name or an everyday word (`target`, `apple`) the default is
no, because it would hide ordinary text too.

### 3. Which agent

```text
Which coding agent will you run in this folder?
  1) Claude Code
  2) OpenCode
  3) Both
  4) Other: the wizard prints the values to set by hand at the end
```

For Claude Code it reminds you about the folder name, the same warning
as at the top of this page.

### 4. Attachments, images, video and audio

```text
File attachments (PDFs and other files) and images can't be redacted: the
proxy can't read inside them, so a client name in a PDF or a screenshot
reaches the provider. Titles, file names and plain-text documents are
redacted either way. Blocking one refuses any request that carries it.
Block file attachments? [Y/n]
Block images (this also stops screenshots and pasted pictures)? [Y/n]
```

For OpenCode (or Both, or Other) the wizard also asks whether to block
video and audio, which only agents on the Chat Completions API can send.

All default to block. After these comes the question about base64 (see
[Base64](./rules.md#base64)), which defaults to yes:

```text
Config files, Kubernetes secrets and PowerShell commands often carry base64.
When a piece is replaced, the model cannot read it directly, but it can still
decode it with a shell command.
Check base64 text for client data, and replace it if any is found? [Y/n]
```

Keep the media blocked unless you need the agent to read
PDFs or screenshots, and then prefer extracting the text locally. You
can change any of them later; see
[Attachments, images, video and audio](./rules.md#attachments-images-video-and-audio).

### 5. Which API this engagement talks to

```text
Which API is this engagement talking to?
  1) Claude (Anthropic): uses whatever Claude Code is already signed in with
  2) z.ai
  3) Manual / another provider: writes a placeholder skeleton to edit by hand
  (currently: Claude)
> 1
```

For Claude Code, choose 1 unless you have a reason not to. redactproxy
never asks for an Anthropic credential: Claude Code's own authentication
is forwarded through untouched.

For z.ai the wizard asks for your key, and for OpenCode which API to use
and which kind of key you have. The wizard writes OpenCode's settings
only for z.ai; for other providers it prints the values to enter by
hand. See [Providers and API formats](./providers.md) and
[Configuring OpenCode](./opencode.md).

After this the wizard checks the folder you are standing in against the
rules you entered. `~/engagements/eng-2026-014` doesn't contain any of
them, so nothing is printed. If the folder were named after the client,
say `~/clients/xyzcorp-pentest`, you would see:

```text
WARNING: this folder's path ("/home/you/clients/xyzcorp-pentest") currently matches your own block-list pattern "(?i)XYZCorp":
it WILL be sent unredacted on every request from here. Claude Code puts a name built from this path in its own system prompt. It is checked but not rewritten, so the name is sent.
Consider a different folder name.
```

Rename the folder to close this. For a folder set up only for
OpenCode on Chat Completions this is a note rather than a warning, since
OpenCode's path is redacted there.

### 6. The agent's settings and the placeholder note

For Claude Code:

```text
Add a note explaining the redaction placeholders to CLAUDE.md (./CLAUDE.md)? [Y/n] y
appended the redaction-placeholder note to ./CLAUDE.md

Configure Claude Code in this folder to use the proxy automatically (writes ./.claude/settings.local.json)? [Y/n] y
wrote ./.claude/settings.local.json

Optional: a per-prompt reminder. In a long session Claude can drift from the
CLAUDE.md note (retyping a placeholder wrongly, commenting on fake IP ranges).
This adds a one-line reminder of the rules to every prompt you send. It costs
about 60 words of input per prompt, and you can remove it from the settings later.
Add the per-prompt reminder? [y/N]
```

The reminder is optional; Enter skips it. See
[the prompt reminder hook](./claude-code.md#the-prompt-reminder-hook).

For OpenCode:

```text
Add a note explaining the redaction placeholders to AGENTS.md (./AGENTS.md)? [Y/n] y
appended the redaction-placeholder note to ./AGENTS.md

Configure OpenCode in this folder to use the proxy (writes ./opencode.json)? [Y/n] y
Allow OpenCode's web search? It sends search text, with real client values,
straight to a search service (Exa, Tavily, ...), not through this proxy [y/N]
wrote ./opencode.json (provider zai-coding-plan through http://127.0.0.1:8787, sharing off, web search off)
```

Say yes to the note and the settings. The note teaches the model what
the placeholder values mean, so it treats them as values to reuse
rather than typos to correct. The settings point the agent at the proxy
and close the channels that bypass it. See
[Configuring Claude Code](./claude-code.md) and
[Configuring OpenCode](./opencode.md).

If a settings file already exists, the wizard lists exactly what it
would change and asks before writing. It merges; it never overwrites.

Claude Code also gets an optional per-prompt reminder, off by default;
see [the prompt reminder hook](./claude-code.md#the-prompt-reminder-hook).

## Start the proxy

In the same folder:

```bash
redactproxy
```

```text
level=INFO msg="rules loaded" disabled_count=0 block_entries=2 domain_entries=1 allow_entries=0 block_attachments=true block_images=true block_video=true block_audio=true
level=INFO msg="redactproxy listening" addr=127.0.0.1:8787 engagement=eng-2026-014 ...

redactproxy is running. This folder's Claude Code is already configured to use it
(.claude/settings.local.json), so just run `claude` here, no export needed.

Type here any time without stopping the proxy: "show", "remove <value>", "rules ...", "help".
```

In an OpenCode folder the banner says instead:

```text
redactproxy is running. This folder's OpenCode is configured to use it (opencode.json), so just run `opencode` here.
```

No `--engagement` needed: the wizard left a `.redactproxy-engagement`
marker in this folder and every later command run from here picks the
name up from it.

Leave this terminal open. It is also a live console: see
[Tokens and the live console](./tokens.md#the-live-console).

## Start the agent

In a second terminal, in the same folder:

```bash
claude      # or
opencode
```

That's it. The agent reads this folder's settings and its traffic now
goes through the proxy. With z.ai and OpenCode, save your key first with
`opencode auth login` if you didn't type it into the wizard.

## Without the wizard

Skipping the wizard is fine for Claude Code. You lose the `CLAUDE.md`
note and the settings hardening, and have to point Claude Code at the
proxy yourself:

```bash
redactproxy --engagement eng-2026-014    # terminal 1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787    # terminal 2
claude
```

`ANTHROPIC_BASE_URL` only applies to the shell you set it in. Close that
terminal when you're done with the engagement, or `unset` it, so an
unrelated session later doesn't go through the same proxy by accident.

For OpenCode, write `opencode.json` by hand from
[Configuring OpenCode](./opencode.md).

## Check it's working

The agent's own answers can't tell you: replies come back with real
values restored, so they look the same whether or not anything was
redacted. Check on the proxy's side instead.

Ask the agent to read a file that holds a client value, then type this
in the proxy's own terminal:

```text
show
```

That prints every mapping minted so far, real value on the left and
placeholder on the right. A value listed there was replaced before the
request left your machine. A value you expected but don't see was not
recognized: add a rule for it (see [Rules](./rules.md)).

To see each substitution as it happens, restart the proxy once with
`--debug-level replacements`. That writes real values to `debug.log`,
so turn it off again afterwards (see
[Debug logging](./security/debug-logging.md)).

## What next

- [How redaction works](./concepts.md) for what's actually happening.
- [Rules: what to redact](./rules.md) to add values mid-engagement.
- [Coverage and limits](./security/gaps.md) before you use it with real
  client data. This is the important one.
