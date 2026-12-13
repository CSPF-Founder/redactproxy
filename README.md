# RedactProxy

A local, two-way redaction proxy for AI coding agents:
[Claude Code](https://claude.com/claude-code),
[OpenCode](https://opencode.ai), or any other agent that talks to its
provider over the Anthropic Messages API or the OpenAI Chat Completions
API. It sits between the agent and the provider (Claude, z.ai, or
another): on the way out it replaces real client data (domains, IPs,
emails, credentials, and more) with stable fake values, and on the way
back it puts the real ones in again. The model only ever sees the
fakes. Your tool calls still run against real infrastructure.

Built for pentest and consulting teams who want to use an AI coding
agent on a live engagement without that client's data reaching the
model provider.

## Why

When you run an AI coding agent on a live engagement, everything it
touches ends up in the model: client domains, internal hostnames,
credentials out of a config dump, employee emails, the client's own
name. Almost none of it has any reason to leave your machine. The model
doesn't need the real hostname to reason about a finding. It needs one
that stays the same every time it sees it.

That is all the proxy does. It rewrites the API traffic and nothing
else: it adds no prompts and restricts no tools. The setup wizard is
separate and asks before each change: it points the agent at the proxy,
adds settings that stop it sending data around the proxy, and offers a
short note about placeholders for `CLAUDE.md` or `AGENTS.md`. The proxy
listens on loopback only, and refuses any other address
unless you explicitly pass `--allow-non-loopback` (see [Listening beyond
loopback](#listening-beyond-loopback)).

## How it works

```mermaid
%%{init: {'theme':'base','themeVariables':{
  'actorBkg':'#2f6fb2','actorBorder':'#2f6fb2','actorTextColor':'#ffffff',
  'actorLineColor':'#6e7681','signalColor':'#6e7681','signalTextColor':'#6e7681',
  'noteBkgColor':'#48525c','noteTextColor':'#ffffff','noteBorderColor':'#6e7681',
  'lineColor':'#6e7681'}}}%%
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

A given real value always maps to the same fake one for the life of an
**engagement** (one client project), so the model can still work out
that two hosts belong to the same organization without ever seeing which
organization. Each engagement keeps its own storage and shares nothing
with the others.

"Token" here means a redaction placeholder, not the unit an LLM's
context window is measured in.

> Before you point this at real client data: `--debug-level` anything
> above `off` writes real client values to `debug.log` in plaintext.
> Leave it off unless you are actively debugging, and never share that
> file. See [Debug logging](#debug-logging).

## Documentation

The full manual is in [`docs/`](docs/src/SUMMARY.md), published at
<https://cspf-founder.github.io/redactproxy/>. The guides cover install
and your first engagement, the `rules` and `tokens` commands, Claude
Code and OpenCode configuration, providers, and the threat model with
its known gaps. The
reference section documents the CLI, every detector category, the
placeholder shapes, and `rules.json`.

Start with
[Your first engagement](https://cspf-founder.github.io/redactproxy/quickstart.html).
Read [Known gaps](https://cspf-founder.github.io/redactproxy/security/gaps.html)
before you point this at real client data.

## Quick start

```bash
go install github.com/CSPF-Founder/redactproxy/cmd/redactproxy@latest
```

Or from a clone, if you plan to change anything:

```bash
git clone https://github.com/CSPF-Founder/redactproxy.git
cd redactproxy
make install        # builds into (go env GOPATH)/bin
```

Check your shell can find it:

```bash
redactproxy -h
```

If that comes back "command not found", `$GOPATH/bin` isn't on your
`PATH`. Run `make build` instead and use `./bin/redactproxy` everywhere
`redactproxy` appears below.

Now set up an engagement:

```bash
cd /path/to/your/engagement-folder
redactproxy wizard --engagement eng-2026-014
```

The wizard first collects the client names and domains you always want
redacted, and whether to block attachments and images (both blocked by
default, since their contents can't be redacted). Then it asks which
agent you will run (Claude Code, OpenCode, both, or another) and which
provider the engagement talks to (real Claude, z.ai, or another). It
finishes by offering two things for this folder:

- a note explaining the placeholder shapes, in `CLAUDE.md` for Claude
  Code or `AGENTS.md` for OpenCode;
- the agent's settings: `.claude/settings.local.json` for Claude Code,
  `opencode.json` for OpenCode. They point the agent at the proxy and
  close the agent's own channels that bypass it entirely (see [What this
  doesn't protect](#what-this-doesnt-protect)).

It also warns if the folder you run it in is named after the client.
Claude Code puts a name built from that path into a part of every
request the proxy never scans, so no rule can redact that copy (the
other copies of the path are scanned).

Then, in the same folder:

```bash
redactproxy      # terminal 1
claude           # terminal 2, or `opencode`; the wizard already pointed it at the proxy
```

Or, for Claude Code, without the wizard:

```bash
redactproxy --engagement eng-2026-014    # terminal 1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787    # terminal 2
claude
```

`ANTHROPIC_BASE_URL` is what Claude Code reads to decide where to send
its traffic. It only applies to the shell you set it in, so close that
terminal when you're done with the engagement (or `unset` it) to avoid
an unrelated session later going through the same proxy by accident.

`redactproxy memory` prints a short note worth pasting into the
engagement's `CLAUDE.md` or `AGENTS.md`. It explains what the
placeholder shapes mean, so the model treats them as values to reuse
verbatim instead of typos to correct.

Skipping the wizard is fine. You just lose those two conveniences, the
note and the settings hardening, and have to do them yourself. For
OpenCode, see
[Configuring OpenCode](https://cspf-founder.github.io/redactproxy/opencode.html).

## Storage locations

Each engagement is a self-contained directory under a base data
directory, `$HOME/.redactproxy` by default or wherever `--data-dir`
points:

```
$HOME/.redactproxy/
└── engagements/
    └── eng-2026-014/
        ├── tokens.db      # real <-> fake mapping (bbolt), persists across runs
        ├── rules.json     # enabled categories, block/allow entries, media settings
        ├── upstream.txt   # this engagement's API provider, if not Anthropic
        └── debug.log      # opt-in only, contains REAL values when enabled
```

Passing `--engagement` also drops a `.redactproxy-engagement` marker in
the working directory, and later commands run from that folder pick the
name up from there, so you only have to type it once. Passing a
different name overwrites the marker.

None of this is sent anywhere. There is no telemetry, no sync, no
backup.

## Command reference

```
redactproxy [flags]             start the proxy
redactproxy wizard [flags]      interactive engagement setup, start here
redactproxy rules <subcommand>  show | validate | enable | disable | block | allow | remove
                                attachments | images | video | audio
redactproxy tokens <subcommand> show | remove, against already-minted tokens
redactproxy memory [--write P]  print (or append) the placeholder note (CLAUDE.md, AGENTS.md)
redactproxy version             print the build this binary was made from
```

Every subcommand takes `-h`. A few things worth knowing up front.

`rules block "XYZCorp"` redacts that value wherever it appears,
matching case-insensitively as a substring, so it catches
"XYZCorporation" too. If the value is a domain, add `--domain`;
see [Blocking a domain](#blocking-a-domain).

`rules allow "mylab.internal"` is the opposite, and matches the exact
value only, except that a domain also covers the hosts under it (a host
covers just itself). That's deliberately narrower than `block`: an
allow entry takes protection away, so it should be as specific as
possible.

`rules disable <category>` turns off a detector category
(`cloud.aws`, `network.mac`, and so on) for one engagement. `rules
show` lists all of them with descriptions. It also flags the
`allowlist.*` categories, where disabling one means *more* gets
redacted rather than less.

`rules images allow` (and `attachments`, `video`, `audio`) lets that
kind of media through. All four block by default, because the proxy
can't redact inside a PDF, a picture or a recording.

You can type the same things into a running proxy's terminal (`show`,
`remove <value>`, `rules ...`, `help`) if you'd rather not interrupt a
session to fix a mapping.

Rule changes apply to everything sent from then on, including the
earlier turns the agent resends with every request, because the proxy
re-redacts the whole history each time. That cuts both ways. A new
`block` rule scrubs the value from every later request, but can't recall
the requests that already carried it, so start a fresh conversation if
that matters. And disabling a category or adding an `allow` entry
un-redacts too: the next request sends those earlier values in the
clear, even if they were tokenized before. Change those before a
conversation starts, not in the middle of one. See [Where rules do and
don't reach back](https://cspf-founder.github.io/redactproxy/security/gaps.html#where-rules-do-and-dont-reach-back).

### Blocking a domain

By default `rules block` treats its value as opaque text: matched and
redacted, nothing about it preserved. Add `--domain` when the value
really is a domain and it gets the same structure-preserving treatment
as any domain the tool finds on its own, everywhere that domain turns
up, whether as a subdomain, inside an email address, or in a URL:

```bash
redactproxy rules block --domain "xyzcorp-fixture.internal"
```

The wizard's "Domains" prompt does this for you, so anything entered
there already counts as a domain entry.

Always give the base domain, no `www.` and no subdomain. Subdomains,
emails and URLs are resolved from the base automatically; it doesn't
work in the other direction. Entering a subdomain by mistake still
works, since it resolves back to the base, but the CLI will point it
out.

Internal-only names work too: an Active Directory forest, a private
naming scheme, anything that will never appear on a public TLD list.
`--domain` takes your word for it and only checks that the value is
syntactically a hostname. A URL, an email address or an arbitrary
string still gets added, but as an ordinary literal value, with a
warning explaining why.

The same thing by hand in `rules.json` is an `is_domain` field:

```json
{"value": "xyzcorp-fixture.internal", "regex": false, "is_domain": true}
```

A hand-edited file gets no interactive warning, so a nonsensical
`is_domain` (set on a URL by accident, say) is handled quietly instead
of breaking anything: it falls back to an ordinary literal block value,
and `redactproxy` logs a one-time warning at startup or reload.

## Debug logging

`--debug-level` controls diagnostic logging to `debug.log`, off by
default. Every level above `off` writes real client values to disk in
plaintext. Treat the file like the engagement data itself and delete it
when you're done.

| Level | Logs |
|---|---|
| `off` (default) | nothing |
| `new` | the real value the first time each one is seen |
| `replacements` | every substitution, every time |
| `full` | entire request/response bodies, real and tokenized |

Levels are cumulative. `full` in particular grows fast, because every
logged request body is the whole conversation history so far, so the
log is rotated and gzipped once it passes `--debug-log-max-mb` (10 MiB
by default).

## Agents, providers and API formats

The proxy redacts two API formats: Anthropic Messages, which Claude Code
uses, and OpenAI Chat Completions, which OpenCode uses with z.ai and
most other providers. A request with a body sent to any other path is
refused rather than forwarded, including the OpenAI Responses,
Embeddings and legacy Completions APIs, so an agent that only speaks
the Responses API, such as Codex CLI, does not work.

`--upstream` takes the provider's base URL. It defaults to real Claude.
The wizard sets up z.ai interactively, including the provider key and,
for OpenCode, which API and which kind of z.ai key to use. Each
engagement remembers its own choice, so different client projects can
run against different providers side by side. See
[Providers and API formats](https://cspf-founder.github.io/redactproxy/providers.html).

For OpenCode, prefer Chat Completions: on the Messages API OpenCode puts
the working directory and the whole `AGENTS.md` into the system prompt,
which the proxy leaves untouched. The wizard and the proxy both warn
about it.

One proxy can serve Claude Code and OpenCode in the same folder at once.
To run several engagements at once, start one `redactproxy` per
engagement on its own `--listen` address and point each agent at the
matching port. One process serves exactly one engagement.

## Listening beyond loopback

By default `--listen` must be a loopback address (`127.0.0.1`, `::1`,
`localhost`), and anything else, including the bare `:8787` shorthand
that binds every interface, is refused. If the agent genuinely runs on
a different machine (a VM, a container, a jump box), add
`--allow-non-loopback`:

```bash
redactproxy --listen 10.0.5.20:8787 --allow-non-loopback
```

Read the warning it prints before you rely on this. The proxy has **no
authentication**, and it detokenizes every response, so anyone who can
reach the port and has an API key of their own can send requests through
it and get this engagement's real values back. Use it only on a network
you fully control, firewall the port to the one machine that needs it,
and stop the proxy when you are done.

If that machine reaches the proxy by DNS name rather than by IP address,
also list the name with `--allow-host`, for example
`--allow-host buildbox.lan`. Requests addressed to any other name are
refused.

## What this doesn't protect

Detection is regex-based and only ever sees request and response
bodies. Known gaps:

- PDFs, images, video and audio. The proxy can't redact inside them, so
  each is blocked by default; allowing one sends it as it is. Extract
  the text locally and have the agent read that.
- The Messages API `system` field, which is never changed, so Claude
  Code's own prompt goes out exactly as sent. Custom agent prompts,
  output styles and `--append-system-prompt` travel in it, so keep
  client details out of them. OpenCode on the Messages API puts the
  working directory and `AGENTS.md` there; use Chat Completions.
- Encoded data. A `.env` piped through `base64`, an `xxd` dump,
  Terraform state: all of it goes straight through. Decode it locally
  and look first.
- Names and prose. Only recognizable shapes get detected, so client
  names, codenames and similar need `rules block`.
- Bare apex domains on file-extension TLDs (`.do`, `.ai`, `.rs`, `.sh`,
  `.py` and friends), since `main.rs` and `logo.ai` are far more often
  filenames. Use `rules block --domain` for those.
- Your folder name. Claude Code puts a name derived from the working
  directory in the `system` field, which is never scanned, so don't name
  an engagement folder after the client. redactproxy warns about it but
  can't fix it.
- `thinking` blocks on the Messages API, which are signed by the API and so can't be
  rewritten. If a real value leaks some other way, the model can
  restate it there permanently. Start a new conversation.
- HTTP headers, forwarded verbatim and never inspected.
- The agent's own transcripts, which keep the real values you saw on
  screen, same as terminal scrollback.
- The agent's other traffic. Claude Code's feature flags and token
  refresh don't go through `ANTHROPIC_BASE_URL` at all; OpenCode can
  share sessions, use other providers, and run web searches that send
  real values straight to a search service. The wizard's settings close
  what config can close, and the proxy checks them at startup.

Found one that isn't on this list? Please open an
[issue](https://github.com/CSPF-Founder/redactproxy/issues), describing
the shape of the value rather than the value itself.
[SECURITY.md](SECURITY.md) covers what to report privately instead.

## Building and testing

```bash
make build   # bin/redactproxy for the current platform
make test    # go test ./...
make race    # go test -race -count=1 ./...
make vet     # go vet ./...
make lint    # golangci-lint (installed separately)
make check   # vet + race, run this before calling anything done
make fuzz    # exploratory fuzzing, 60s per target
make dist    # cross-compiled binaries (linux/darwin/windows, amd64/arm64)
```

Requires Go 1.26.6 or newer. See [CONTRIBUTING.md](CONTRIBUTING.md) to
work on the code and [SECURITY.md](SECURITY.md) for where to report
what.

## License

Copyright (C) 2026 Cyber Security & Privacy Foundation

Released under the [GNU General Public License v3.0 or later](LICENSE)
(`GPL-3.0-or-later`). This program comes with ABSOLUTELY NO WARRANTY;
see the license for details.
