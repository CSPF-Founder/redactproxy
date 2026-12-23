# Coverage and limits

<a id="known-gaps"></a>

redactproxy detects values by their shape, in the request and response
bodies of model API traffic. This page lists what follows from that:
what is blocked by default, what a few minutes of setup closes, and the
limits to know about. Each entry starts with what to do.

If you find something that isn't here, please open an
[issue](https://github.com/CSPF-Founder/redactproxy/issues). See
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
for the smaller set of findings that go through private reporting
instead.

## At a glance

| Entry | What to do |
|---|---|
| **Blocked by default** | |
| [Attachments, images, video and audio](#attachments-images-video-and-audio) | Keep them blocked; turn them into text locally instead |
| **Closed by setup** | |
| [Your folder name](#your-folder-name) | Name the folder after an engagement code, not the client |
| [Names and prose](#names-and-prose) | Add every client name with `rules block` before you start |
| [The Messages API system prompt](#the-messages-api-system-prompt) | OpenCode: use Chat Completions. Claude Code: keep client details out of custom agents and system-prompt flags |
| [The agent's non-proxied traffic](#the-agents-non-proxied-traffic) | Let the wizard write the agent's settings |
| [Bare apex domains on file-extension TLDs](#bare-apex-domains-on-file-extension-tlds) | `rules block --domain` for a client apex on `.ai`, `.sh`, `.do` ... |
| [Domains that read as code](#domains-that-read-as-code) | `rules block --domain` for the client's domain |
| [A client's name at a vendor](#a-clients-name-at-a-vendor) | Block the name as well as the domain |
| [Where rules do and don't reach back](#where-rules-do-and-dont-reach-back) | Set rules before a conversation starts |
| **Limits to know about** | |
| [Encoded data](#encoded-data) | Base64 is checked; decode other formats locally first |
| [`thinking` blocks](#thinking-blocks) | If a real value got out, start a new conversation |
| [Parts of the request that are not scanned](#parts-of-the-request-that-are-not-scanned) | Don't name MCP servers or tools after the client |
| [HTTP headers](#http-headers) | Keep client data out of custom headers |
| [Transcripts and scrollback](#the-agents-transcripts-and-your-scrollback) | Treat them as engagement data |
| [Values restored in another form](#values-restored-in-another-form) | Check case and phone spacing where they matter |
| [Over-redaction](#over-redaction) | `rules allow` the false positive |
| [How detection works](#how-detection-works) | Try it with `redactproxy check` on sample data first |

# Blocked by default

## Attachments, images, video and audio

Keep these blocked, and turn them into text on your own machine instead:
a PDF or document converter for files, OCR for screenshots and scans, a
local transcription tool for recordings. The agent then reads the text
file, which gets a normal pass through redaction. Read the result before
the agent does: OCR and transcription can misspell a client name so that
it no longer matches your block entry.

When an agent reads a PDF or an image, it sends the file itself to the
API. OpenCode can also send video and audio. The proxy cannot redact
inside any of these: there is no safe way to rewrite text in a PDF, and
none at all in a picture or a recording. So a request carrying one is
refused by default. If you allow one (`redactproxy rules images allow`,
and so on), a client report, a scanned contract or a screenshot of an
admin panel goes out exactly as it is on disk.

A document's title, a file name and a plain-text document are redacted
either way. A link to media that holds client data is refused even where
the media itself is allowed.

If you allowed any of them, in the wizard or with `rules ... allow`,
block them again; the change applies to a running proxy within a couple
of seconds:

```bash
redactproxy rules attachments block   # PDFs and other files
redactproxy rules images block        # screenshots and pictures
redactproxy rules video block         # video (Chat Completions)
redactproxy rules audio block         # audio (Chat Completions)
```

Content of a type the proxy does not recognise at all, such as a block
from a newer API feature, is refused whatever these settings say (see
[Fail closed](../concepts.md#fail-closed)). See also
[Attachments, images, video and audio](../rules.md#attachments-images-video-and-audio).

# Closed by setup

## Your folder name

**Name engagement folders after an engagement code, not after the
client.** This is the most important entry on the page: Claude Code
sends its folder path in a part of the request the proxy does not
rewrite, so the name of the folder is sent whatever `rules.json` says.

How much of this applies depends on the agent:

| Agent | Folder path in a part that is not rewritten? |
|---|---|
| Claude Code | Yes: a name built from it, in the `system` field, and it is sent |
| OpenCode on the Messages API | Yes: the full path, in the `system` field; the request is refused if it matches a rule |
| OpenCode on Chat Completions | No: its system prompt is redacted like any message |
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
  Code's own prompt. It is checked but not rewritten (see
  [The Messages API system prompt](#the-messages-api-system-prompt)).

So a folder called `acme-bank-pentest` sends "acme bank" to the model on
every request. A `rules block` entry covers the copies in `messages` and
`safeguards`, but not the one in `system`, and turning dots into dashes
keeps even a domain-named folder like `acme-bank.com` from looking like
a domain there. Renaming the folder is the way to close it.

A domain inside a path is also not detected on its own: in
`/home/you/acme-bank.com/notes` it is redacted only if it is on your
block list or the proxy has already seen `acme-bank.com` somewhere else,
in the same request or earlier.

The advice holds for OpenCode too: even on Chat Completions only a client
name you added as a rule is redacted from the path, and Claude Code run
in the same folder later would send it.

redactproxy checks for this. If your working directory matches one of
your own block entries, the wizard warns when you set up, and the proxy
warns at startup and on every rule reload. The warning names the agent
that sends it; a folder set up only for OpenCode on Chat Completions
gets a note instead, since the path is redacted there:

```text
level=WARN msg="current directory matches a block-list pattern and WILL be sent
to the upstream API unredacted..." cwd=/home/you/acme-bank-pentest
```

With OpenCode on the Messages API the message says instead that requests
from the folder are refused, or sent with the path in them if the proxy
runs with `--allow-unscanned-system`.

The check compares the folder name with the rules you added. It cannot
know a client name you have not told it about.

## Names and prose

Add every client name with `rules block` before you start: the legal
name, trading names, product names, codenames, and the names of people
if they matter. The wizard's first question is for this.

A name has no shape a detector could recognize. After the folder name
this entry has the widest reach, because a company name turns up in URL
paths, ticket references, code comments, commit messages and file names.

Spell the entry as your data does. Spacing, letter case, zero-width
characters and soft hyphens are allowed for, but other spellings are
not: `Müller` written with a separate combining accent (as macOS file
names store it), `\u00fc` escapes in raw JSON output, lookalike letters
from another alphabet, or a multi-word name
written joined up (`AcmeCorp`). Add those spellings as entries of their
own if your data has them. A multi-word entry already matches
`Acme_Corp`, `Acme-Corp` and the URL and HTML forms of a space; see
[Rules](../rules.md).

The name in an email address is recognized as part of the address. The
agent can use it alone, for example in a `grep` pattern made from
`jane.roe@acmecorp.com`, and `jane.roe` is then sent as it is. The
placeholder note asks the agent not to. Block the name if it matters.

## The Messages API system prompt

For OpenCode, use Chat Completions. For Claude Code, keep client names,
hosts and addresses out of custom agents, output styles and system-prompt
flags; put engagement details in `CLAUDE.md` or in the conversation,
which are scanned.

On the Messages API the system prompt travels in its own top-level
`system` field. It is checked but not rewritten. With Claude Code the
proxy warns you and sends it; other agents are refused if client data is
found. Leaving it unchanged keeps Claude Code's own prompt exactly as
Claude Code sent it.

In detail, when the field holds something the proxy would redact
elsewhere (a blocked name, a domain, an address, a key):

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

**OpenCode.** On the Messages API, OpenCode puts the working directory
and the whole `AGENTS.md` there, along with any other instruction files
you configured. A blocked client name in `AGENTS.md` or in the folder
path gets every request refused until you take it out.

On Chat Completions the system prompt is an ordinary message and is
redacted. It is the wizard's default and recommended choice for z.ai.
The wizard warns when you pick the Messages API for OpenCode, and the
proxy warns at startup in a folder whose OpenCode uses it:

```text
WARNING: this folder's OpenCode uses the Anthropic Messages API (zai-coding-plan). Its
system prompt, with the working directory and the whole AGENTS.md, is not redacted;
a request with client data in it is blocked.
To have it redacted, run `redactproxy wizard` here and choose Chat Completions.
```

OpenCode with Claude has only the Messages API. In that setup keep
client details out of `AGENTS.md` and out of the folder path.

## The agent's non-proxied traffic

Let the wizard write the agent's settings. Only model requests go
through the proxy; anything else an agent sends goes where it was going,
and the settings switch off what can be switched off.

**Claude Code.** Feature flags, token refresh and several tools do not
go through `ANTHROPIC_BASE_URL` at all. The wizard's settings close what
configuration can close: the `Artifact` tool (which publishes unredacted
to claude.ai), Remote Control, and the `WebFetch` preflight that sends
target hostnames to Anthropic directly. If you didn't run the wizard, the
proxy warns at startup and lists exactly what is missing. See
[Configuring Claude Code](../claude-code.md).

**OpenCode.** Session sharing to opencode.ai, any provider other than
the proxied one, and a small model on another provider all go around the
proxy. Web search runs on your machine and sends the real query to its
search service. The wizard's `opencode.json` closes the first three and
asks about web search, and the proxy checks the file at startup. See
[Configuring OpenCode](../opencode.md).

**Other agents.** The proxy cannot see their settings. Go through the
list in [Other agents](../other-agents.md).

## Bare apex domains on file-extension TLDs

Add the client's apex domain with `rules block --domain` when it sits on
an ending that is also a file type: `.do`, `.ai`, `.rs`, `.sh`, `.py` and
friends. These are not detected as bare apex domains, because `main.rs`
and `logo.ai` are far more often filenames.

Subdomains and URLs on such a TLD are detected normally; only the bare
apex form is excluded. A name on `.ai` or `.in` is also detected before a
colon or a query (`acme.in: 10.1.2.3`), where it is a host more often
than a file.

## Domains that read as code

Add the client's domain with `rules block --domain` if it could be read
as code or sits on one of the endings below. A domain added that way is
redacted in every spelling.

`errors.Is`, `log.info`, `p.Internal` and `r.mu` have the shape of a
domain. A lower-case name with a capitalised ending, a one-letter name,
and a logger's `.info` are therefore left alone, unless written as a URL
or email host, or followed by a path or a port. Common endings such as
`.com` and `.io` are never read this way. Once a domain has been seen as
a host it is redacted in every spelling.

A domain joined to a `_`, as in a tool's output file
(`scan_portal.acmebank.com_80.txt`), is redacted on `.com` and on two-part
endings such as `.co.uk`. On other endings, which are also names of
members in code (`self.org_id`), it is redacted there once the domain has
been seen elsewhere.

Endings that are single companies' own (`.barclays`) or everyday words
in code (`.map`, `.inc`, `.zip`) are not detected at all.

The names of .NET, Java and Android types and packages
(`System.IO.File`, `java.net.URL`, `org.apache.commons.io`) are left
alone too.

## Internal domains on unusual endings

Add an internal domain with `rules block --domain` if it ends in `.home`,
`.private`, `.domain` or `.test`. Those are everyday words in code, so
they are not detected on their own. The usual internal endings, such as
`.local`, `.corp`, `.lan`, `.internal` and `.intranet`, are.

## A client's name at a vendor

Block the client's name as well as its domain:
`rules block "acmecorp"` covers `acmecorp.sharepoint.com`, Slack
workspaces, storage buckets and code hosting accounts. Adding only the
domain `acmecorp.com` does not, so the wizard asks about the name as
well.

Without it, `acmecorp.sharepoint.com` becomes `acmecorp.tok....com`:
subdomain labels are kept, and here the label is the client.

## Where rules do and don't reach back

Set rules before a conversation starts. The agent resends the whole
conversation on every request, with the real values in it, and the proxy
redacts all of it each time, so a rule change applies to every request
from then on, earlier turns included:

- **Adding a block rule** scrubs the value from every later request,
  earlier turns included. It cannot recall the requests that already
  carried it. Start a fresh conversation if that matters.
- **Disabling a category, or adding an allow entry, un-redacts.** The
  next request sends the matching values from earlier turns in the
  clear, even though earlier requests carried them as placeholders.
  Placeholders already minted keep being swapped back either way.

Any of these changes also rewrites earlier turns, which the API sees as
an edited history. That causes one prompt-cache miss, and on models that
bind thinking blocks to the conversation the API may drop or reject the
earlier thinking blocks. If requests start failing after a rule change,
start a fresh conversation. Upgrading redactproxy in the middle of a
conversation has the same effect whenever the new version detects more,
or less, than the old one.

# Limits to know about

## Encoded data

Base64 is decoded and checked. Decode other formats locally first: hex,
compressed or encrypted data, base64 inside base64, very short pieces,
and pieces broken up by quotes or `>` marks.

In detail, a piece of base64 of 24 characters or more is decoded, wrapped
lines are joined, and the text is checked like any other. If it holds
client data, the whole piece becomes one placeholder, which is swapped
back byte for byte. This covers Kubernetes secrets, a `.env` piped
through `base64`, base64 values in Terraform state, and PowerShell's
`-EncodedCommand`. Not covered:

- hex and `xxd` dumps, gzip and other compressed or encrypted data, and
  base64 inside base64;
- pieces under 24 characters, and pieces broken up by quotes or `>`
  marks, such as a string split over several lines of source code;
- base64 with its `+` or `/` URL-encoded (`%2B`, `%2F`);
- text in single-byte encodings other than Windows-1252 and Latin-1, such
  as Windows-1251, and anything else that decodes to mostly binary data,
  such as an image or a certificate;
- the rest of a very long piece: the first 1 MB of decoded text is
  checked, and the proxy's console says so when a piece is longer.

The placeholder note (`CLAUDE.md` or `AGENTS.md`) asks the model to
decode with a shell command and show only what it needs, so that the
decoded content gets a normal pass through redaction. See
[the CLAUDE.md note](../claude-code.md#the-claudemd-note). The check can
be switched off with `rules disable encoded.base64`; see
[Rules](../rules.md#base64).

Ordinary escaping is not encoding in this sense. Text inside a JSON
string, a log line with `\n` written out, `%20`-style URL escapes and
HTML entities are read through: `\n10.1.2.3`, `https:\/\/host` and
`\"password\":\"...\"` are all detected. What is not: an address or a
phone number with its own separators escaped (`2001%3Adb8%3A%3A1`), a `+`
for a space, and UTF-16 text outside base64.

## `thinking` blocks

If a real value reached the model, start a new conversation. The model
can restate it in a thinking block, and that restatement stays for the
life of the conversation.

This one is about the Messages API. The API signs thinking content: the
text and its signature together are a proof the API checks when the
conversation is sent back, so any edit makes the next request fail.
Thinking blocks therefore pass through unmodified in both directions.

On Chat Completions there is no signature: reasoning text a client sends
back is scanned like any other text.

## Parts of the request that are not scanned

Don't name an MCP server or a tool after the client, and keep client data
out of the fields below. They go to the API as sent.

On the Messages API, besides `system`:

- **MCP server and tool names.** A tool is named
  `mcp__<server>__<tool>`, and the name is an identifier the API
  matches on, so it cannot be rewritten. The tool's description and
  schema text are scanned.
- **Every tool that is not an MCP tool**, that is, whose name does not
  start with `mcp__`: its description and schema. For Claude Code these
  are its own built-in tools. Another agent's own tools are not scanned
  here either, so keep client data out of their descriptions.
- **Parts created on the provider's side:** `server_tool_use`, web search
  and code execution results, citations, and compaction. They hold
  placeholders only, unless the conversation was started without the
  proxy: then begin a new one.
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
  cannot be rewritten. Descriptions and schema text are scanned.
- **A `response_format` schema**, which is your client's own output
  schema, and the model name.
- **The names of unrecognized fields that hold no text:** a number, a
  boolean, null, or a list or object of only those. They pass; an
  unrecognized field with a string anywhere in it blocks the request.
- **A tool schema's `pattern`** and the other keywords that decide what
  validates. Rewriting them would change which calls are valid.

## HTTP headers

Keep client data out of custom headers. Headers are forwarded verbatim
and not inspected. That is what makes credential passthrough work, and it
means anything carried in a header is not redacted.

## The agent's transcripts and your scrollback

Handle these under the same rules as the rest of the engagement data.
Claude Code and OpenCode both store the real values you saw on screen,
because placeholders are swapped back before the response reaches them.
The same goes for terminal scrollback. The proxy controls what reaches
the provider, not what stays on your machine.

## Values restored in another form

Check these where the exact spelling matters. They are the same value,
written another way:

- Phone numbers written with spaces are restored without the spaces. This
  is about international numbers: `+91 98450 12345` comes back as
  `+919845012345`. US and Canadian numbers come back as written.
- Domains and email names come back in lower case, and IPv6 addresses in
  their shortest form. A MAC address in mixed case comes back in lower
  case. A Kerberos realm is
  case-sensitive; see [Placeholder shapes](../reference/placeholders.md#properties-worth-relying-on).

## Over-redaction

Fix a false positive for good with `rules allow`, and drop the mapping
already minted with `tokens remove`. Commands still work, because the
real value is put back. The model may misread a hidden version number;
fix it with `rules allow`.

The proxy inspects text with no notion of code structure, so something
merely domain-shaped (`config.live`, where `.live` is a real suffix) can
get replaced. Two common code shapes are handled: names that look like
filenames on a colliding TLD (`main.rs`, `server.py`, `table.style`), and
method calls whose name is also a TLD (`datetime.now()`,
`subprocess.run(...)`, `m.group(1)`), recognized by the `(` that follows.
Plain attribute access (`config.live`, `user.email`) has no such signal
and can still be replaced.

<a id="detection-is-best-effort-not-a-guarantee"></a>

## How detection works

No pattern-based tool finds everything, so check with
`redactproxy check` on sample data first.

The detector set covers the shapes that show up in pentest work. It is
tested against realistic tool output (nmap, whois, dig, gobuster,
Metasploit) and a corpus of false-positive traps; see
[How it is tested](./threat-model.md#how-it-is-tested). That is evidence,
not proof of coverage.

An address joined to a `_`, as tools name their output files
(`nmap_10.1.2.3.xml`, `10.1.2.3_scan.txt`), is replaced and restored like
any other. Two kinds of name stay readable until their network has been
seen elsewhere, because the number is nearly always a version: Debian and
RPM packages (`foo_1.2.3.4_amd64.deb`) and `version_1.2.3.4`. An address
joined to a letter (`host10.1.2.3`) or written with dashes
(`scan_10-1-2-3.xml`) is not recognized.

A password has no shape, so it is found by its label or by the tool that
printed it; [Categories](../reference/categories.md) lists both. Not
covered: `&pass=...`, and a cracked
SHA-1 hash with its password (`<40 hex>:password`), which looks the same
as a Git commit and file name.

Add a password with `rules block` if it is unusual and you know it. An
unquoted one (`password=...`) may be missed or only partly found:

- one that starts with `$` or `/` is taken for a variable or a path;
- one that contains `;`, `&`, `,`, `<`, `>`, a space, or a `)`, `]` or
  `}` without its opening bracket, is taken to end there;
- one made only of letters (`changeme`) is taken for a name in code.

In quotes these are found (`password="Win;ter,2025"`), but not a leading
`$` or `/`.

A cloud provider's own host names, such as
`ec2-54-210-11-12.compute-1.amazonaws.com`, are on the built-in
allowlist, so the name stays readable, but the client's address written
in it is replaced, the same as on its own.

A hostname with no dot (`fileserver`) is an ordinary word outside a URL
or an `@host:port`; add those with `rules block`. Reserved documentation
names and addresses are left alone on purpose. See
[What is deliberately not detected](../reference/categories.md#what-is-deliberately-not-detected).

Two things nobody has built yet, if you want to extend the coverage: a
local named-entity model for names in prose, and more Windows and Active
Directory artifacts (UNC paths, `domain\username`, LDAP DN components).
See
[CONTRIBUTING.md](https://github.com/CSPF-Founder/redactproxy/blob/main/CONTRIBUTING.md).
