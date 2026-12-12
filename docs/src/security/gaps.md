# Known gaps

Detection is regex-based and only ever sees request and response bodies.
These are the gaps that follow from that, written down so they are
decisions you make rather than surprises you discover.

If you find one that isn't here, please open an
[issue](https://github.com/CSPF-Founder/redactproxy/issues). See
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
for the smaller set of findings that go through private reporting
instead.

## Your folder name

**The most important one, and the one redaction cannot fix.** How much
of it applies depends on the agent:

| Agent | Folder path in an unscanned part of the request? |
|---|---|
| Claude Code | Yes: a name built from it, in the `system` field |
| OpenCode on the Messages API | Yes: the full path, in the `system` field |
| OpenCode on Chat Completions | No: its system prompt is scanned like any message |
| Another agent | Depends on the agent; assume yes on the Messages API |

Claude Code sends your working directory with every request, in more
than one place:

- **The environment details in `messages`**, and, in auto mode, the
  `safeguards` field. Both are scanned, so the path there is redacted
  wherever it matches a detector or one of your `rules block` entries.
- **The project-memory directory name in the `system` field.** Claude
  Code builds it from the path with every `/` and `.` turned into `-`,
  so `~/clients/acme-bank-pentest` becomes
  `-home-you-clients-acme-bank-pentest`. That field is deliberately never
  scanned: it is Anthropic's own prompt boilerplate, and blanket-scanning
  it does more harm than good.

So a folder called `acme-bank-pentest` sends "acme bank" to the model on
every single request, bypassing every block and allow rule no matter how
thorough `rules.json` is. A `rules block` entry covers the copies in
`messages` and `safeguards`, but not the one in `system`, and turning
dots into dashes keeps even a domain-named folder like `acme-bank.com`
from looking like a domain there.

A domain inside a path is also not detected on its own: in
`/home/you/acme-bank.com/notes` it is redacted only once the proxy has
seen `acme-bank.com` somewhere else, in the same request or earlier, or
it is on your block list.

There is no fix in the tool for the `system` copy. **Name engagement
folders after an engagement code, never after the client.** That holds
for OpenCode as well: even on Chat Completions only a client name you
added as a rule is redacted from the path, and Claude Code run in the
same folder later would send it.

redactproxy checks for this. If your working directory matches one of
your own block entries, the wizard warns when you set up and the proxy
warns at startup and on every rule reload. The warning names the agent
that leaks it; a folder set up only for OpenCode on Chat Completions
gets a note instead, since the path is redacted there:

```text
level=WARN msg="current directory matches a block-list pattern and WILL be sent
to the upstream API unredacted..." cwd=/home/you/acme-bank-pentest
```

That check only fires when the folder name matches a rule you already
added. It cannot catch a client name you never told it about.

## Encoded data

A config file piped through `base64`, an `xxd` dump, Terraform state, a
gzipped blob: all of it goes straight through. Encoded text does not
look like a domain, an email, or a credential to a regex.

Decode it locally and look at it first. The placeholder note
(`CLAUDE.md` or `AGENTS.md`) tells the model to decode to a file with a
shell command and read the file back, so the decoded content gets a
normal pass through redaction instead of arriving unprotected in the
model's own output. See
[the CLAUDE.md note](../claude-code.md#the-claudemd-note).

## Attachments, images, video and audio

When an agent reads a PDF or an image, it sends the file itself to the
API. OpenCode can also send video and audio. The proxy cannot redact
inside any of these: there is no safe way to rewrite text in a PDF, and
none at all in a picture or a recording.

So each is **blocked by default**, and a request carrying one is
refused. If you allow one (`redactproxy rules images allow`, and so on),
a client report, a scanned contract or a screenshot of an admin panel
goes out exactly as it is on disk. A document's title, a file name and
a plain-text document are redacted either way. See
[Attachments, images, video and audio](../rules.md#attachments-images-video-and-audio).

Rather than allowing them, extract the text locally first (`pdftotext
report.pdf report.txt`) and have the agent read the text file, which
gets a normal pass through redaction.

## Claude Code: custom agent prompts and other system-prompt text

On the Messages API the `system` field is never scanned, and it is not only Claude Code's
own text. Anything you add to the system prompt travels in it as you
wrote it:

- the body of a custom agent file (`.claude/agents/<name>.md`), which
  becomes the system prompt of every request that agent makes;
- an output style;
- `--system-prompt` and `--append-system-prompt`.

Keep client names, hosts and addresses out of all of these. Put
engagement details in `CLAUDE.md` or in the conversation, which are
scanned.

## The Messages API system prompt

On the Messages API the system prompt travels in its own top-level
field, and redactproxy never changes it. That keeps Claude Code's own
prompt exactly as Claude Code sent it.

Other agents put more there. OpenCode on the Messages API puts the
working directory and the whole `AGENTS.md`, along with any other
instruction files you configured, so all of it reaches the provider
unredacted whatever your rules say. A client name in `AGENTS.md` or in
the folder path goes out as written.

**Use Chat Completions for OpenCode.** There the system prompt is an
ordinary message and is scanned. It is the wizard's default and
recommended choice for z.ai. The wizard warns when you pick the Messages
API for OpenCode, and the proxy warns at startup in a folder whose
OpenCode uses it:

```text
WARNING: this folder's OpenCode uses the Anthropic Messages API (zai-coding-plan). Its
system prompt, with the working directory and the whole AGENTS.md, goes to the
provider unredacted. Run `redactproxy wizard` here and choose Chat Completions.
```

OpenCode with Claude has only the Messages API. In that setup keep client
details out of `AGENTS.md` and out of the folder path.

## Names and prose

Only recognizable shapes get detected. Client names, trading names,
product names, codenames, employee names in prose: none of them have a
shape. Add them with `rules block`, which is what the wizard's first
prompt is for.

This is the gap with the widest blast radius after the folder name,
because a company name appears in URL paths, ticket references, code
comments, commit messages and file names, none of which any detector can
recognize.

## Bare apex domains on file-extension TLDs

`.do`, `.ai`, `.rs`, `.sh`, `.py` and friends are not detected as bare
apex domains, because `main.rs` and `logo.ai` are far more often
filenames, and a detector that fires on those costs more than one that
misses an edge case.

Add the client's apex domain with `rules block --domain` when it sits on
one of those. Subdomains and URLs on such a TLD are still detected
normally; it is specifically the bare apex form that is excluded.

## `thinking` blocks

This one is about the Messages API. Thinking content is signed by the
API. The text and its signature
together are a cryptographic proof the API validates on replay, so any
edit invalidates it and the next request fails.

That means thinking blocks pass through unmodified in both directions.
If a real value reaches the model some other way, the model can restate
it in a thinking block, and that restatement is permanent for the life
of the conversation. **Start a new conversation** if that happens.

On Chat Completions there is no signature: reasoning text a client sends
back is scanned like any other text.

## Parts of the request that are not scanned

On the Messages API, besides `system`, these fields go to the API as
sent:

- **MCP server and tool names.** A tool is named
  `mcp__<server>__<tool>`, and the name is an identifier the API
  matches on, so it cannot be rewritten. Don't name an MCP server after
  the client. The tool's description and schema text are scanned.
- **Built-in tool definitions.** They are Claude Code's own text.
- **`mcp_servers`**, the API-side MCP connector: its URLs and
  authorization tokens. Claude Code's ordinary local MCP servers do not
  use this field.
- **`stop_sequences`** and **`metadata`**.

On Chat Completions:

- **Tool and function names.** The model calls a tool by name, so it
  cannot be rewritten. Don't name a tool or an MCP server after the
  client. Descriptions and schema text are scanned.
- **A `response_format` schema**, which is your client's own output
  schema, and the model name.
- **The names of unrecognized fields whose value is a number, a boolean
  or null.** The values cannot hold text, so such fields pass; an
  unrecognized field with any other value blocks the request.

## HTTP headers

Forwarded verbatim, never inspected. This is what makes credential
passthrough work, and it means anything carried in a header is not
redacted.

## The agent's transcripts and your scrollback

Claude Code and OpenCode both store the real values you saw on screen,
because detokenization happens before the response reaches them. Same
for terminal scrollback. The proxy controls what reaches the provider, not what stays
on your machine.

Handle those under the same rules as the rest of the engagement data.

## The agent's non-proxied traffic

Only model requests go through the proxy. Anything else an agent sends
goes where it was going.

**Claude Code.** Feature flags, token refresh, and several tools do not
go through `ANTHROPIC_BASE_URL` at all. The wizard's settings hardening
closes what configuration can close: the `Artifact` tool (a confirmed
leak path publishing unredacted to claude.ai), Remote Control, and the
`WebFetch` preflight that sends target hostnames to Anthropic directly.
If you didn't run the wizard, the proxy warns at startup and lists
exactly what is missing. See
[Configuring Claude Code](../claude-code.md).

**OpenCode.** Session sharing to opencode.ai, any provider other than
the proxied one, and a small model on another provider all go around the
proxy. Web search runs on your machine and sends the real query to its
search service. The wizard's `opencode.json` closes the first three and
asks about web search, and the proxy checks the file at startup. See
[Configuring OpenCode](../opencode.md).

**Other agents.** The proxy cannot see their settings. Go through the
list in [Other agents](../other-agents.md).

## Over-redaction

The opposite failure, and mostly harmless. The proxy inspects text with
no notion of code structure, so something merely domain-shaped
(`config.live`, where `.live` is a real suffix) can get tokenized.

Two common code shapes are handled: names that look like filenames on a
colliding TLD (`main.rs`, `server.py`, `table.style`), and method calls
whose name is also a TLD (`datetime.now()`, `subprocess.run(...)`,
`m.group(1)`), recognized by the `(` that follows. Plain attribute
access (`config.live`, `user.email`) has no such signal and can still be
tokenized.

Operationally this costs nothing: the real value is substituted back
before anything executes, on every response rather than just the first,
so commands run correctly regardless. Fix it permanently with `rules
allow`, and drop the mapping already minted with `tokens remove`.

## Detection is best-effort, not a guarantee

The detector set covers the shapes that show up in pentest work and is
tested against a realistic corpus (nmap, whois, dig, gobuster,
Metasploit output) plus a false-positive trap corpus. It is not a proof
of coverage.

Two things nobody has built yet, if you want the gaps closed: a local
NER model for prose-shaped PII, and more Windows/AD artifacts (UNC
paths, `domain\username`, LDAP DN components). See CONTRIBUTING.md.

## Where rules do and don't reach back

The agent resends the whole conversation on every request, with the
real values in it, and the proxy redacts all of it each time. So a rule
change applies to every request from then on, earlier turns included:

- **Adding a block rule** scrubs the value from every later request,
  earlier turns included. It cannot recall the requests that already
  carried it. Start a fresh conversation if that matters.
- **Disabling a category, or adding an allow entry, un-redacts.** The
  next request sends the matching values from earlier turns in the
  clear, even though earlier requests carried them tokenized. Make
  these changes before a conversation starts, not in the middle of one.
  Placeholders already minted keep detokenizing correctly either way.

Any of these changes also rewrites earlier turns, which the API sees as
an edited history. That costs one prompt-cache miss, and on models that
bind thinking blocks to the conversation (Claude Opus 5.5 and Fable 5.1,
for example) the API may drop or reject the earlier thinking blocks. If
requests start failing after a rule change, start a fresh conversation.
Upgrading redactproxy in the middle of a conversation has the same
effect whenever the new version detects more, or less, than the old one.
