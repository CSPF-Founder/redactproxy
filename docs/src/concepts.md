# How redaction works

## The round trip

```mermaid
sequenceDiagram
    participant CC as Agent (Claude Code, OpenCode)
    participant RP as redactproxy
    participant API as Provider (Anthropic, z.ai)

    CC->>RP: request (real PII)
    Note over RP: find text fields, tokenize:<br/>real value -> stable fake
    RP->>API: request (tokens only)
    API-->>RP: response (tokens)
    Note over RP: detokenize:<br/>fake -> real
    RP-->>CC: response (real PII)
```

Two directions, and the order is what makes it usable:

**Outbound.** The proxy parses the request body, finds the strings that
carry content, runs the detectors over them, and replaces every real
value it recognizes with a placeholder. The upstream API sees only
placeholders.

**Inbound.** Every placeholder in the reply is swapped back to its real
value before the reply reaches the agent, the model's reasoning included.
So when the model writes a shell command against a placeholder hostname,
the agent receives the real hostname and runs against real
infrastructure.

That substitution happens on **every** response, not just the first. A
command the model re-issues ten turns later still resolves correctly,
and the model never has to have seen the real value to write a command
that works against it.

## A worked example

Some `nmap` and config-dump output, as the agent would send it:

```text
Nmap scan report for mail.xyzcorp-fixture.internal (10.42.7.19)
Host is up (0.021s latency).
443/tcp open  ssl/http nginx
Found admin contact: rahul.menon@xyzcorp-fixture.internal
MAC Address: 00:1b:44:11:3a:b7 (Dell)
Recovered from the app config file:
  AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
  DATABASE_URL=postgres://appuser:s3cr3tpw@db.xyzcorp-fixture.internal:5432/prod
Reference doc: https://github.com/xyzcorp/deploy-notes
```

What the model actually receives:

```text
Nmap scan report for mail.toke7cd7f9300975a35.internal (198.18.0.19)
Host is up (0.021s latency).
443/tcp open  ssl/http nginx
Found admin contact: user-962affc51e5d@toke7cd7f9300975a35.internal
MAC Address: 02:00:00:89:d9:44 (Dell)
Recovered from the app config file:
  AWS_ACCESS_KEY_ID=AKIAFAKEFD6A1E30DD3A
  DATABASE_URL=postgres://appuser:FAKE-PASSWORD-309a9a8476a680fb4a61481c@db.toke7cd7f9300975a35.internal:5432/prod
Reference doc: https://github.com/xyzcorp/deploy-notes
```

Read that side by side, because nearly every design decision is visible
in it:

- The `mail.` subdomain survives, and the same org placeholder appears
  in both the hostname and the email address, so the relationship
  between them is intact.
- The host octet `.19` survives; only the /24 network changed.
- The AWS key still looks like an AWS key, so the model knows what it
  found.
- In the connection string only the password and the host are replaced.
  The password has the same placeholder wherever else it turns up, so
  the model can see that it is used again.
- The `nginx` version banner, the latency, the port, and the comment
  naming the MAC address vendor (Dell) are untouched. They aren't
  client-identifying.
- `github.com` is untouched, because it's on the built-in allowlist.
- **`xyzcorp` in the GitHub URL path is untouched**, because a
  company name in a path has no detectable shape. That is exactly what
  the wizard's "Customer name variations" prompt is for, and the reason
  it's the first question it asks.

## Stability

A given real value always maps to the same placeholder for the life of
an engagement.

The model can still reason that `tok1a2b3c4d5e6f7890.com` and
`mail.tok1a2b3c4d5e6f7890.com` belong to the same organization, that a
finding on one host relates to a finding on another, that an email
address belongs to the same company as a web server. It just never
learns which organization that is.

Mappings live in `tokens.db` in the engagement's own directory. They
persist across restarts, so the placeholder the model saw yesterday is
still the same one today.

## Structure is preserved where it helps

Placeholders are not opaque blobs when the structure carries useful,
non-identifying context:

- A domain keeps its real public suffix. `xyzcorp-fixture.co.uk`
  becomes `tok<hex>.co.uk`, so country and sector context survives.
- An IPv4 address keeps its real host octet, and only the /24 network is
  replaced. Hosts that were adjacent stay adjacent.
- An email keeps its shape, with a placeholder local part at a
  placeholder domain.
- A credential keeps its vendor prefix. An AWS key still looks like an
  AWS key (`AKIAFAKE...`), so the model knows what kind of secret it is
  looking at without seeing the secret.

Every placeholder shape is documented in
[Placeholder shapes](./reference/placeholders.md). All of them are
built to stay clear of real values: the fake IPv4 range is RFC 2544
benchmarking space, fake US and Canadian phone numbers use the reserved
555-01XX range, and most fake credentials carry a `FAKE` marker.

## What gets scanned

The proxy knows two API formats, and routes each request by its path:
a path ending in `/chat/completions` is OpenAI Chat Completions, and
`/v1/messages` (with `count_tokens` and batches) is Anthropic Messages.
A request with a body sent to any other path is refused with a `400`,
because the proxy cannot know which of its fields hold text. See
[Providers and API formats](./providers.md).

In both, only the strings that carry content are scanned, and the rest
of the body is left exactly as it is.

### Anthropic Messages (Claude Code)

The content-carrying strings are the `messages` array in a request,
and the `content` array in a response. That is where operator and
tool-output text lives.

In auto mode, Claude Code also sends a `safeguards` field so the API can
review each tool call before it runs. Its context repeats local details
the conversation already describes: the working directory, the git
remote, your permission allow and deny rules, and the auto-mode notes
from your settings. Every text value in it is scanned with the same
placeholders as the conversation, so the server's review sees the same
redacted values the model does. Only the field's type tags and the
tool-call IDs it refers to are left as they are. The review's verdicts
come back in `safeguard_results`, which the proxy returns unchanged.

Checked or passed on, but not rewritten:

- The top-level `system` field, which is checked but not rewritten; see
  [The Messages API system prompt](./security/gaps.md#the-messages-api-system-prompt).
- `redacted_thinking` blocks, which are encrypted. A `thinking` block is
  signed over the model's own text, so it is sent back exactly as the
  model wrote it; see [`thinking` blocks](./security/gaps.md#thinking-blocks).
- Server-executed tool blocks (web search, web fetch, code execution,
  server-side tool search). These run on Anthropic's own infrastructure.
  The model writes their inputs, such as a search query, from the
  already redacted conversation, and their results come from the web or
  Anthropic's sandbox rather than from your machine.
- Server-side `compaction` blocks. The summary is signed
  and must go back byte-for-byte, and it was written from the already
  redacted conversation.
- Images and documents such as PDFs, which are binary payloads rather
  than text. A request carrying one is refused by default; if you allow
  them, the file goes out whole. A document's title and a plain-text
  document are scanned. See
  [Attachments, images, video and audio](./rules.md#attachments-images-video-and-audio).

A body is scanned whenever it is JSON, whatever its `Content-Type`
header says; one that starts like JSON but is malformed is blocked, and
a body that is not JSON at all, such as a form upload, is refused with
a `415`. Valid JSON that is not an object (a bare string, number or
array), which no API here accepts and no walker would read, is blocked
like a malformed body. A gzip-compressed body is decompressed, scanned and forwarded
uncompressed. Any other `Content-Encoding` is refused with a `415`,
because a body the proxy cannot read is one it cannot redact.

Message Batches are covered as well, for other agents you point at the
proxy (Claude Code does not use them): each entry of a create-batch body
is scanned like a normal request, and each line of the batch's results
has its real values restored.

The definitions of MCP tools in the `tools` array are scanned too: the
tool's description, and the descriptions, titles, defaults, enum values
and examples in its input schema. An MCP server is yours, and its
descriptions often name client hosts. Tool names, property names and
the rest of the schema are left as they are, and the definitions of
Claude Code's built-in tools are never touched. The redacted text is
the same on every request, so the prompt cache is not affected, and an
enum value the model picks is restored before your MCP server sees it.

MCP tool calls and results **are** scanned, unlike the server-executed
blocks above. What separates them is where the tool runs: web search and
code execution run on Anthropic's own infrastructure, while an MCP
server is local infrastructure you control (a database query tool, an
internal API client, a custom tool of your own), and its output is
exactly the kind of sensitive data this proxy exists to keep off the
wire.

The proxy sits between the agent and the API, never between the agent
and your MCP server.
The local connection to that server is not intercepted, not blocked, and
not modified. What gets scanned is the copy of the exchange carried in
the API body: an `mcp_tool_result` is tokenized on the way out, and an
`mcp_tool_use` in a response is detokenized before Claude Code executes
it, so the MCP server itself receives the real values, exactly as `Bash`
does. The same goes for `search_result` blocks inside a tool result: a
local search tool's titles, URLs and snippets are scanned like any other
tool output.

A few block types are protocol markers with no content of their own, and
pass through unchanged: `tool_reference` (Claude Code loading a deferred
tool through tool search), `tool_addition` and `tool_removal` (an MCP
server connecting or disconnecting mid-session), and `fallback` (the API
switched to another model after a refusal). Each is accepted only in its
exact known shape; one carrying any other field is treated as unknown.

Switching models never needs anything from the proxy, whether by `/model`
or by a refusal fallback: placeholders are stable for the engagement, so
the new model sees the same ones. If a refusal cuts a streamed response
off mid-block, the partial text is still restored in full, so the copy
Claude Code sends back when it continues on a fallback model matches
what the API produced.

The rewrite is surgical: only the matched spans change, and every other
byte, including JSON key order, is preserved. That matters because
prompt caching is a prefix match on exact bytes, so a reserialized body
would silently destroy caching.

### OpenAI Chat Completions (OpenCode)

The same idea, with three deliberate differences.

**The system prompt is scanned.** An agent on Chat Completions has no
separate system field: its system prompt is an ordinary message.
OpenCode's carries the working directory and the project's `AGENTS.md`,
both of which can name the client, so system and developer messages are
scanned like the rest.

**Every tool definition is scanned.** The description and schema text
of each tool, since OpenCode's own tool descriptions can carry the
working directory. Tool and function names are left as they are: the
model calls tools by name. A tool call's arguments are JSON inside a
string, and are redacted key by key and value by value.

**It is strict about fields.** Every field is checked against the
fields Chat Completions is known to have, and a request with a field the
walker does not recognize is refused, because a field nobody has looked
at could carry sensitive text. A field whose value is a number, a boolean
or null passes, since none of those can hold text; providers add plenty
of them.

Also scanned: message text and refusals, reasoning text the agent
sends back (`reasoning_content`), a participant's `name`, an attached
file's file name, `stop` sequences and `user`. In responses, streamed or
not, message text, reasoning text and tool calls are restored.

Not scanned: the model name, a `response_format` schema (the agent's
own schema, checked for shape), and media parts. Image, video and audio
parts, and file data, are refused by default, each with its own setting.

Unchanged messages are sent byte for byte the same, so prompt caching
keeps working. When a value is recognised later, earlier messages are
updated too, so the model can see where it appears again.

## Detection is regex-based

There is no model and no network call. A
detector is a pattern plus a validation step, and the full set is in
[Detector categories](./reference/categories.md).

What follows from that:

- **Shapes get caught, prose does not.** An IP, an email, an API key, a
  domain: caught. A client's name, a codename, a project name: not
  caught, because there is no shape to match. That is what
  [rules](./rules.md) are for, and why the wizard asks for names first.
- **Base64 is decoded and checked.** If the text inside holds sensitive
  data, the whole piece becomes one placeholder. Decode other formats
  locally first: hex, compressed or encrypted data; see
  [Encoded data](./security/gaps.md#encoded-data).
- **False positives happen.** The proxy inspects text and has no notion
  of code structure, so something merely domain-shaped (`config.live`,
  where `.live` is a real suffix) can occasionally get tokenized. Method
  calls like `datetime.now()` and filename-like names like `server.py`
  are recognized and left alone. The rest is harmless in operation,
  since the real value is substituted back before anything executes,
  and `rules allow` fixes it permanently.

## Fail closed

If the proxy cannot finish redacting a request, it returns an error
rather than forwarding bytes. An unredacted forward is the one outcome
this project treats as worse than a broken request. A malformed body, a
detector that errors, a token store that can't commit: all of them fail
the request instead of passing it through. So does a content block of a
type the proxy doesn't recognize, such as one from a newer API feature:
the request is refused with an error naming the type, rather than
forwarded with that block unscanned. The same goes for a Chat
Completions field the proxy does not know, and for a request body sent
to an API path it has no walker for.

A refused request gets an error that the agent shows you, saying why:

```text
blocked by the local proxy: chat completions request has an unrecognized top-level
field "metadata"; blocking rather than risking unredacted content reaching the model
```

## Speed

You will not notice redactproxy in normal work. With real Claude Code it
added about 11 ms before the first word of a reply, while the model
itself took about 2 seconds.

Each text is checked once and then remembered, so long conversations
stay fast: a new message in a 200 KB conversation adds about 14 ms.

Even a single new tool output of 1 MB, far more than agents normally send
in one go, is checked in about 4 seconds, and only once. The model needs
time to read that much as well.

## Cost

Scanning a body is the expensive part, so results are cached by content
hash: any given string is scanned once, however many times you send it.
The agent resends the whole conversation every turn, so after the first
turn most of a request is cache hits and costs close to nothing to
redact.

Two things are not cached.

The first is minting a token for a value the store has never seen. Each
new value is its own committed write, which is what lets the store
survive being killed at any point without losing the mapping for a value
already sent to the model. A body that discovers hundreds of new values
at once, the first run of a full-subnet `nmap` being the obvious case,
pays all of those writes in one request and can visibly stall it.
Sending the same output again is free, because by then every value is
known and the scan itself is cached.

The second is the response direction. Detokenizing scans for
placeholders every time, with no equivalent cache, because the model can
return known placeholders in any arrangement it likes. That cost scales
with response size rather than with how much you have redacted so far.
