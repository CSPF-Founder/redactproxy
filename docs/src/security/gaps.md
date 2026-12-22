# Known gaps

Detection is regex-based and only ever sees request and response bodies.
These are the gaps that follow from that, written down so they are
decisions you make rather than surprises you discover.

If you find one that isn't here, please open an
[issue](https://github.com/CSPF-Founder/redactproxy/issues). See
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
for the smaller set of findings that go through private reporting
instead.

## At a glance

What to do about each, most important first:

| Gap | What to do |
|---|---|
| [Your folder name](#your-folder-name) | Name the folder after an engagement code, never the client |
| [Names and prose](#names-and-prose) | Add every client name with `rules block` before you start |
| [The Messages API system prompt](#the-messages-api-system-prompt) | OpenCode: use Chat Completions. Claude Code: keep client details out of custom agents and system-prompt flags |
| [Attachments, images, video and audio](#attachments-images-video-and-audio) | Keep them blocked (`redactproxy rules images block`, and so on); turn them into text locally instead |
| [Encoded data](#encoded-data) | Decode locally to a file, then let the agent read the file |
| [The agent's non-proxied traffic](#the-agents-non-proxied-traffic) | Let the wizard write the agent's settings |
| [`thinking` blocks](#thinking-blocks) | If a real value got out, start a new conversation |
| [Parts of the request that are not scanned](#parts-of-the-request-that-are-not-scanned) | Don't name MCP servers or tools after the client |
| [HTTP headers](#http-headers) | Keep client data out of custom headers |
| [Transcripts and scrollback](#the-agents-transcripts-and-your-scrollback) | Treat them as engagement data |
| [Bare apex domains on file-extension TLDs](#bare-apex-domains-on-file-extension-tlds) | `rules block --domain` for a client apex on `.ai`, `.sh`, `.do` ... |
| [Where rules do and don't reach back](#where-rules-do-and-dont-reach-back) | Set rules before a conversation starts |
| [Over-redaction](#over-redaction) | `rules allow` the false positive |

## Your folder name

**The most important one, and the one redaction cannot fix.** How much
of it applies depends on the agent:

| Agent | Folder path in an unscanned part of the request? |
|---|---|
| Claude Code | Yes: a name built from it, in the `system` field |
| OpenCode on the Messages API | Yes: the full path, in the `system` field; refused if it matches a rule |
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
  `-home-you-clients-acme-bank-pentest`. The `system` field is Claude
  Code's own prompt, and redactproxy never changes it (see
  [The Messages API system prompt](#the-messages-api-system-prompt)).

So a folder called `acme-bank-pentest` sends "acme bank" to the model on
every single request, whatever `rules.json` says. A `rules block` entry
covers the copies in `messages` and `safeguards`, but not the one in
`system`, and turning dots into dashes keeps even a domain-named folder
like `acme-bank.com` from looking like a domain there.

A domain inside a path is also not detected on its own: in
`/home/you/acme-bank.com/notes` it is redacted only if it is on your
block list or the proxy has already seen `acme-bank.com` somewhere else,
in the same request or earlier.

There is no fix in the tool for the `system` copy. **Name engagement
folders after an engagement code, never after the client.** That holds
for OpenCode too: even on Chat Completions only a client name you added
as a rule is redacted from the path, and Claude Code run in the same
folder later would send it.

redactproxy checks for this. If your working directory matches one of
your own block entries, the wizard warns when you set up, and the proxy
warns at startup and on every rule reload. The warning names the agent
that leaks it; a folder set up only for OpenCode on Chat Completions
gets a note instead, since the path is redacted there:

```text
level=WARN msg="current directory matches a block-list pattern and WILL be sent
to the upstream API unredacted..." cwd=/home/you/acme-bank-pentest
```

The check only fires when the folder name matches a rule you already
added. It cannot catch a client name you never told it about.

## Names and prose

Only recognizable shapes get detected. Client names, trading names,
product names, codenames and employee names in prose have no shape. Add
them with `rules block`, which is what the wizard's first question is
for.

After the folder name this is the gap with the widest reach, because a
company name turns up in URL paths, ticket references, code comments,
commit messages and file names, none of which a detector can recognize.

A block entry also has to be spelled the same way as the text. Spacing,
letter case, zero-width characters and soft hyphens are allowed for, but
other spellings are not: `Müller` written with a separate combining
accent (as macOS file names store it), `\u00fc` escapes in raw JSON
output, lookalike letters from another alphabet, a defanged
`acme[.]com`, or a multi-word name written joined up (`AcmeCorp`). Add
those spellings as entries of their own if your data has them. A
multi-word entry already matches `Acme_Corp`, `Acme-Corp` and the URL
and HTML forms of a space; see [Rules](../rules.md).

The name in an email address is only recognized as part of the address.
The agent can use it alone, for example in a `grep` pattern made from
`jane.roe@acmecorp.com`, and `jane.roe` is then sent as it is. Block the
name if it matters.

## The Messages API system prompt

On the Messages API the system prompt travels in its own top-level
`system` field, and redactproxy never changes it. That keeps Claude
Code's own prompt exactly as Claude Code sent it.

The proxy does look at the field. When it holds something the proxy
would redact elsewhere (a blocked name, a domain, an address, a key):

- a request from Claude Code is sent as it is, and the proxy's console
  warns once per value;
- a request from any other agent is refused, unless the proxy was
  started with `--allow-unscanned-system`.

The check finds what redaction finds, no more. It cannot spot a client
name that has no block rule: with such a name in the system prompt, a
request from any agent, OpenCode included, is sent as it is. Add the
name with `rules block` before you start.

**Claude Code.** Besides its own text, the field carries anything you
add to the system prompt, as you wrote it:

- the body of a custom agent file (`.claude/agents/<name>.md`), which
  becomes the system prompt of every request that agent makes;
- an output style;
- `--system-prompt` and `--append-system-prompt`.

Keep client names, hosts and addresses out of all of these. Put
engagement details in `CLAUDE.md` or in the conversation, which are
scanned.

**OpenCode.** On the Messages API, OpenCode puts the working directory
and the whole `AGENTS.md` there, along with any other instruction files
you configured. A blocked client name in `AGENTS.md` or in the folder
path gets every request refused until you take it out.

**Use Chat Completions for OpenCode.** There the system prompt is an
ordinary message and is scanned. It is the wizard's default and
recommended choice for z.ai. The wizard warns when you pick the Messages
API for OpenCode, and the proxy warns at startup in a folder whose
OpenCode uses it:

```text
WARNING: this folder's OpenCode uses the Anthropic Messages API (zai-coding-plan). Its
system prompt, with the working directory and the whole AGENTS.md, is not redacted;
a request with client data in it is blocked.
To have it redacted, run `redactproxy wizard` here and choose Chat Completions.
```

OpenCode with Claude has only the Messages API. In that setup keep
client details out of `AGENTS.md` and out of the folder path.

## Attachments, images, video and audio

When an agent reads a PDF or an image, it sends the file itself to the
API. OpenCode can also send video and audio. The proxy cannot redact
inside any of these: there is no safe way to rewrite text in a PDF, and
none at all in a picture or a recording.

So each is **blocked by default**, and a request carrying one is
refused. If you allow one (`redactproxy rules images allow`, and so on),
a client report, a scanned contract or a screenshot of an admin panel
goes out exactly as it is on disk. A document's title, a file name and
a plain-text document are redacted either way.

**This gap is closed by settings.** If you allowed any of them, in the
wizard or with `rules ... allow`, block them again; the change applies
to a running proxy within a couple of seconds. Content of a type the
proxy does not recognise at all, such as a block from a newer API
feature, is refused whatever these settings say (see
[Fail closed](../concepts.md#fail-closed)).

```bash
redactproxy rules attachments block   # PDFs and other files
redactproxy rules images block        # screenshots and pictures
redactproxy rules video block         # video (Chat Completions)
redactproxy rules audio block         # audio (Chat Completions)
```

See [Attachments, images, video and audio](../rules.md#attachments-images-video-and-audio).

Rather than allowing them, turn them into text on your own machine and
have the agent read the text file, which gets a normal pass through
redaction: a PDF or document converter for files, OCR for screenshots
and scans, a local transcription tool for recordings. Read the result
before the agent does: OCR and transcription can misspell a client name
so that it no longer matches your block entry.

## Encoded data

A config file piped through `base64`, an `xxd` dump, Terraform state, a
gzipped blob: all of it goes straight through. Encoded text does not
look like a domain, an email or a credential to a regex.

Decode it locally and look at it first. The placeholder note
(`CLAUDE.md` or `AGENTS.md`) tells the model to decode to a file with a
shell command and read the file back, so the decoded content gets a
normal pass through redaction instead of arriving unprotected in the
model's own output. See
[the CLAUDE.md note](../claude-code.md#the-claudemd-note).

Ordinary escaping is not encoding in this sense. Text inside a JSON
string, a log line with `\n` written out, `%20`-style URL escapes and HTML
entities are read through: `\n10.1.2.3`, `https:\/\/host` and
`\"password\":\"...\"` are all detected. What is not: an address or a phone
number with its own separators escaped (`2001%3Adb8%3A%3A1`), a `+` for a
space, a defanged `10[.]1[.]2[.]3`, and UTF-16 text.

## The agent's non-proxied traffic

Only model requests go through the proxy. Anything else an agent sends
goes where it was going.

**Claude Code.** Feature flags, token refresh and several tools do not
go through `ANTHROPIC_BASE_URL` at all. The wizard's settings close what
configuration can close: the `Artifact` tool (a confirmed leak path that
publishes unredacted to claude.ai), Remote Control, and the `WebFetch`
preflight that sends target hostnames to Anthropic directly. If you
didn't run the wizard, the proxy warns at startup and lists exactly what
is missing. See [Configuring Claude Code](../claude-code.md).

**OpenCode.** Session sharing to opencode.ai, any provider other than
the proxied one, and a small model on another provider all go around the
proxy. Web search runs on your machine and sends the real query to its
search service. The wizard's `opencode.json` closes the first three and
asks about web search, and the proxy checks the file at startup. See
[Configuring OpenCode](../opencode.md).

**Other agents.** The proxy cannot see their settings. Go through the
list in [Other agents](../other-agents.md).

## `thinking` blocks

This one is about the Messages API. The API signs thinking content: the
text and its signature together are a proof the API checks when the
conversation is sent back, so any edit makes the next request fail.

That means thinking blocks pass through unmodified in both directions.
If a real value reaches the model some other way, the model can restate
it in a thinking block, and that restatement stays for the life of the
conversation. **Start a new conversation** if that happens.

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
- **Claude Code's own settings and protocol values:** `thinking`,
  `context_management`, `output_config`, `tool_choice` and the model
  name.

Any other top-level field, such as one from a newer API feature, has its
text scanned.

On Chat Completions:

- **Tool and function names.** The model calls a tool by name, so it
  cannot be rewritten. Don't name a tool or an MCP server after the
  client. Descriptions and schema text are scanned.
- **A `response_format` schema**, which is your client's own output
  schema, and the model name.
- **The names of unrecognized fields that hold no text:** a number, a
  boolean, null, or a list or object of only those. They pass; an
  unrecognized field with a string anywhere in it blocks the request.
- **A tool schema's `pattern`** and the other keywords that decide what
  validates. Rewriting them would change which calls are valid.

## HTTP headers

Forwarded verbatim, never inspected. This is what makes credential
passthrough work, and it means anything carried in a header is not
redacted.

## The agent's transcripts and your scrollback

Claude Code and OpenCode both store the real values you saw on screen,
because placeholders are swapped back before the response reaches them.
The same goes for terminal scrollback. The proxy controls what reaches
the provider, not what stays on your machine.

Handle those under the same rules as the rest of the engagement data.

## Bare apex domains on file-extension TLDs

`.do`, `.ai`, `.rs`, `.sh`, `.py` and friends are not detected as bare
apex domains, because `main.rs` and `logo.ai` are far more often
filenames, and a detector that fires on those costs more than one that
misses an edge case.

Add the client's apex domain with `rules block --domain` when it sits on
one of those. Subdomains and URLs on such a TLD are still detected
normally; only the bare apex form is excluded. A name on `.ai` or `.in`
is also detected before a colon or a query (`acme.in: 10.1.2.3`), where
it is a host more often than a file.

## Domains that read as code

`errors.Is`, `log.info`, `p.Internal` and `r.mu` have the shape of a
domain. A lower-case name with a capitalised ending, a one-letter name,
and a logger's `.info` are therefore left alone, unless written as a URL
or email host, or followed by a path or a port. Common endings such as
`.com` and `.io` are never read this way. Once a domain has been seen as
a host it is redacted in every spelling, and so is one you added with
`rules block --domain`.

Endings that are single companies' own (`.barclays`) or everyday words
in code (`.map`, `.inc`, `.zip`) are not detected at all. Add a client
on one of those with `rules block --domain`.

## A client's name at a vendor

`acmecorp.sharepoint.com` becomes `acmecorp.tok....com`: subdomain labels
are kept, and here the label is the client. The same goes for Slack
workspaces, storage buckets and code hosting accounts. A
`rules block "acmecorp"` entry covers them all. Adding only the domain
`acmecorp.com` does not, so the wizard asks about the name as well.

## Where rules do and don't reach back

The agent resends the whole conversation on every request, with the
real values in it, and the proxy redacts all of it each time. So a rule
change applies to every request from then on, earlier turns included:

- **Adding a block rule** scrubs the value from every later request,
  earlier turns included. It cannot recall the requests that already
  carried it. Start a fresh conversation if that matters.
- **Disabling a category, or adding an allow entry, un-redacts.** The
  next request sends the matching values from earlier turns in the
  clear, even though earlier requests carried them as placeholders. Make
  these changes before a conversation starts, not in the middle of one.
  Placeholders already minted keep being swapped back either way.

Any of these changes also rewrites earlier turns, which the API sees as
an edited history. That costs one prompt-cache miss, and on models that
bind thinking blocks to the conversation the API may drop or reject the
earlier thinking blocks. If requests start failing after a rule change,
start a fresh conversation. Upgrading redactproxy in the middle of a
conversation has the same effect whenever the new version detects more,
or less, than the old one.

## Over-redaction

The opposite failure, and mostly harmless. The proxy inspects text with
no notion of code structure, so something merely domain-shaped
(`config.live`, where `.live` is a real suffix) can get replaced.

Two common code shapes are handled: names that look like filenames on a
colliding TLD (`main.rs`, `server.py`, `table.style`), and method calls
whose name is also a TLD (`datetime.now()`, `subprocess.run(...)`,
`m.group(1)`), recognized by the `(` that follows. Plain attribute
access (`config.live`, `user.email`) has no such signal and can still be
replaced.

Operationally this costs nothing: the real value is swapped back in
every response before anything runs, so commands work regardless. Fix
it for good with `rules allow`, and drop the mapping already minted with
`tokens remove`.

## Detection is best-effort, not a guarantee

The detector set covers the shapes that show up in pentest work and is
tested against a realistic corpus (nmap, whois, dig, gobuster,
Metasploit output) plus a corpus of false-positive traps. It is not a
proof of coverage.

An address joined to a `_`, as tools name their output files
(`nmap_10.1.2.3.xml`, `10.1.2.3_scan.txt`), is replaced and restored like
any other. Two kinds of name stay readable until their network has been
seen elsewhere, because the number is nearly always a version: Debian and
RPM packages (`foo_1.2.3.4_amd64.deb`) and `version_1.2.3.4`. An address
joined to a letter (`host10.1.2.3`) or written with dashes
(`scan_10-1-2-3.xml`) is not recognized.

A password has no shape, so it is found by its label or by the tool that
printed it; [Categories](../reference/categories.md) lists both. Not
covered: `curl -u user:pass`, `mysql -pPASS`, `&pass=...`, and a cracked
SHA-1 hash with its password (`<40 hex>:password`), which looks the same
as a Git commit and file name.

A cloud provider's own host names, such as
`ec2-54-210-11-12.compute-1.amazonaws.com`, are on the built-in
allowlist, so the name stays readable, but the client's address written
in it is replaced, the same as on its own.

Two things nobody has built yet, if you want the gaps closed: a local
named-entity model for names in prose, and more Windows and Active
Directory artifacts (UNC paths, `domain\username`, LDAP DN components).
See
[CONTRIBUTING.md](https://github.com/CSPF-Founder/redactproxy/blob/main/CONTRIBUTING.md).
