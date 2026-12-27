# Coverage and limits

<a id="known-gaps"></a>

redactproxy finds values by their shape, in the requests and replies of
model API traffic. This page says what is covered, what to do before you
start, and which limits to know about. The exact rules are in
[Detection details](../reference/detection-details.md).

## What is covered

On 16 public sample pentest reports, version 1.0.1 hid 622 of 631 values,
including all 404 IP addresses, all 50 domains and hosts and all 56 email
addresses; see the
[results](./threat-model.md#results).

- Domains, hostnames, IP and MAC addresses, emails and phone numbers
- API keys for 25+ vendors, tokens, private keys, passwords and hashes
- Windows logins (`ACMEBANK\jdoe`), payment cards, IBANs and labelled US
  social security numbers
- Sensitive data inside base64
- Company names and codenames you add with `rules block`
- PDFs, images, video and audio are blocked by default

Every detector is listed in
[Detector categories](../reference/categories.md).

## Do this before you start

| Do this | More |
|---|---|
| Add every company name with `rules block` | [Names](#names-and-prose) |
| Add client domains on endings such as `.ai` or `.sh` with `rules block --domain` | [Domains](#domains-to-add-yourself) |
| Name the folder after an engagement code | [Folder name](#your-folder-name) |
| Keep PDFs, images, video and audio blocked | [Files and media](#attachments-images-video-and-audio) |
| Decode hex, compressed and other formats locally | [Encoded data](#encoded-data) |
| OpenCode: use Chat Completions | [System prompt](#the-messages-api-system-prompt) |
| Let the wizard write the agent's settings | [Other traffic](#the-agents-non-proxied-traffic) |
| Try it on sample data with `redactproxy check` | [How detection works](#how-detection-works) |

## Names and prose

Add every company name with `rules block`: the legal name, trading names,
products, codenames, and people if they matter. Names are not found on
their own, because they have no shape to detect. Spell each one as your
data does; [some spellings](../reference/detection-details.md#spelling-variants-of-blocked-names)
need an entry of their own.

Block the main word of the name on its own: `Acme` also covers `AcmeCorp`,
`Acme Corporation` and a misspelled `Acme Corportation`. If it is an
everyday word that would hide ordinary text, add the full names instead.

Block the name as well as the domain. The domain `acmecorp.com` covers
`acmecorp.sharepoint.com` and a Slack workspace of that name, but not
`acmecorp-files` or `acmecorpbackup`. The name `acmecorp` covers them all.

Also add host names without a dot (`fileserver`); see
[Host names and accounts](../reference/detection-details.md#host-names-and-accounts-without-a-dot).

## Your folder name

Name the folder after an engagement code, not the client. Claude Code
sends the folder name in its system prompt, which is checked but not
rewritten. A folder called `acme-bank-pentest` sends "acme bank" on every
request, even with a block rule.

OpenCode on the Messages API is refused instead, if the path matches a
rule. See [each agent](../reference/detection-details.md#the-folder-path-by-agent).

The wizard and the proxy warn when the folder matches one of your block
entries. They cannot know a company name you have not added.

## Attachments, images, video and audio

Keep these blocked, and turn them into text on your own machine: a
converter for PDFs, OCR for screenshots, a local transcription tool for
recordings. Read the result before the agent does, since a misspelled
company name no longer matches your block entry.

PDFs, images, video and audio cannot be redacted, so they are blocked by
default. If you allow one, it goes out as it is. To block them again, see
[Rules](../rules.md#attachments-images-video-and-audio).

A document's title, a file name and a plain-text document are redacted. A
link to media that holds sensitive data is refused, even where the media is
allowed. So is any content of a type the proxy does not know.

## Encoded data

Decode hex, compressed and other formats locally first. Base64 is
checked: if the text inside holds sensitive data, the whole piece becomes
one placeholder. Very short pieces, and pieces broken up by quotes, are
not checked; see [Base64](../reference/detection-details.md#base64) for
the exact limits. Ordinary escaping, as in JSON and URLs, is
[read through](../reference/detection-details.md#escaped-text), with a
few exceptions.

## The Messages API system prompt

For OpenCode, use Chat Completions, where the system prompt is redacted
like any message. For Claude Code, keep sensitive details out of custom
agents (`.claude/agents/`), output styles, `--system-prompt` and
`--append-system-prompt`. Put them in `CLAUDE.md` or in the conversation,
which are redacted.

On the Messages API the system prompt is checked but not rewritten, so
that Claude Code's own prompt stays exactly as it was sent. If the proxy
finds something it would redact elsewhere:

- **Claude Code:** the request is sent, and the proxy's console warns
  once per value.
- **Other agents:** the request is refused, unless you started the proxy
  with `--allow-unscanned-system`.

The check cannot spot a company name that has no block rule. Such a
request is sent, whichever agent made it.

OpenCode puts the folder path, the whole `AGENTS.md` and your other
instruction files there. OpenCode's Claude provider uses the Messages API, so
keep sensitive details out of all of them. The wizard and the proxy warn
when OpenCode uses this API.

## The agent's non-proxied traffic

Let the wizard write the agent's settings. Only model requests go through
the proxy, and the settings switch off what can be switched off. For
Claude Code and OpenCode the proxy checks them at startup and lists what
is missing.

- **[Claude Code](../claude-code.md):** feature flags, token refresh and
  several tools do not go through the proxy. The settings close the
  `Artifact` tool, Remote Control and the `WebFetch` preflight.
- **[OpenCode](../opencode.md):** they close session sharing, other
  providers and a small model on another provider. Web search sends the
  real query to its search service, so the wizard asks about it.
- **[Other agents](../other-agents.md):** the proxy cannot see their
  settings. Go through the list on that page.

## Domains to add yourself

Add the client's domain with `rules block --domain` if it:

- ends in a [file type](../reference/detection-details.md#endings-that-are-also-file-types),
  such as `.ai`, `.sh` or `.do`;
- [reads as code](../reference/detection-details.md#domains-that-read-as-code),
  or ends in a company's own ending (`.barclays`) or a word such as
  `.zip`;
- is internal and ends in `.home`, `.private`, `.domain` or
  [`.test`](../reference/detection-details.md#unusual-internal-endings).

These are left alone because they are more often file names or code. A
domain in a [path or file name](../reference/detection-details.md#domains-in-paths-and-file-names)
can also be missed until it has been seen elsewhere.

## Where rules do and don't reach back

Set rules before a conversation starts. The agent resends the whole
conversation every time, so a change applies to earlier turns too:

- **A new block rule** hides the value from then on. It cannot recall
  requests already sent; start a new conversation if that matters.
- **Disabling a category or adding an allow entry** sends the matching
  values from earlier turns in the clear. Placeholders already made are
  still swapped back. Disabling a category does not affect passwords and
  other secrets found by their label that were already replaced: they stay
  hidden.

A change, or an upgrade of redactproxy, also means the provider's prompt
cache is rebuilt once. If requests start failing, start a new conversation.

## `thinking` blocks

You see the model's reasoning with the real values in it. It goes back to
the API exactly as the model wrote it, with placeholders.

The API signs these blocks, so their text cannot be edited. If one holds a
value that was recognised only later, it is sent back without its text,
and the console says so once per conversation. On Chat Completions they
are not signed, and reasoning text is redacted like any other.

## Tool and MCP server names

Don't name a tool or an MCP server after the client. The model calls
tools by name, so names are sent as they are. On the Messages API the
descriptions of tools that are not MCP tools are not scanned either. A
few other fields are passed on unscanned; see
[Request parts that are not scanned](../reference/detection-details.md#request-parts-that-are-not-scanned).

## HTTP headers

Headers are passed on unchanged, because your login to the provider
travels in them. Keep sensitive data out of custom headers.

## Transcripts and scrollback

Handle these like the rest of the engagement data. Claude Code, OpenCode
and your terminal keep the real values you saw on screen.

<a id="detection-is-best-effort-not-a-guarantee"></a>

## How detection works

Try `redactproxy check` on sample data first and see what it does with
your kind of data. See also how it is [tested](./threat-model.md#how-it-is-tested).

- **[Passwords](../reference/detection-details.md#passwords):** found by
  their label or by the tool that printed them. Ordinary words, such as
  `password=changeme`, stay readable.
- **[Addresses in some file names](../reference/detection-details.md#addresses-in-file-names-and-version-numbers):**
  found once their network has been seen. Add what you know with
  `rules block`.
- **Not detected:** national ID numbers other than Aadhaar, PAN and US
  social security numbers. Add a pattern with `rules block --regex` if your
  data has them.
- **Replaced by mistake:** a name in code that looks like a domain
  (`config.live`). Commands still work. Fix it with `rules allow`; see
  [Over-redaction](../reference/detection-details.md#over-redaction).
- **Restored in another form:** domains and email names come back in lower
  case. See
  [the list](../reference/detection-details.md#values-restored-in-another-form).

Found something that is not here? Please open an
[issue](https://github.com/CSPF-Founder/redactproxy/issues).
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
lists the few findings to report privately instead.
