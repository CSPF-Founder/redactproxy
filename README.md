# RedactProxy: keep sensitive data out of Claude Code and OpenCode

A local, two-way redaction proxy for AI coding agents:
[Claude Code](https://claude.com/claude-code),
[OpenCode](https://opencode.ai), or any other agent that talks to its
provider over the Anthropic Messages API or the OpenAI Chat Completions
API. It sits between the agent and the provider (Claude, z.ai, or
another): on the way out it replaces sensitive data (domains, IPs,
emails, credentials, and more) with stable fake values, and on the way
back it puts the real ones in again. The model works with the fakes, not
the real values they replace. Your tool calls still run against real
infrastructure.

Built for pentesters, consultants and anyone doing sensitive work who
wants to use an AI coding agent without client or internal data reaching
the model provider.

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

- **Proven on real reports:** on 16 public sample pentest reports,
  version 1.0.0 hid all 404 IP addresses, all 50 domains and hosts, and
  all 25 forms of the blocked client names: 616 of 631 values in total
  ([results](https://cspf-founder.github.io/redactproxy/security/threat-model.html#results))
- **Two-way:** commands run against the real targets, because real values
  are put back before a tool runs
- **Stable:** in one engagement, the same value always gets the same
  placeholder
- **Runs on your machine:** no telemetry, no sync, no cloud service
- **Fails closed:** if redaction fails, the request is not sent
- **Works with** Claude Code, OpenCode and other agents on the Anthropic
  Messages or OpenAI Chat Completions API
- **Built for pentest output:** nmap, Metasploit, Impacket and others
- **Looks inside base64**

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

## What it protects

- Domains, hostnames, IP and MAC addresses, emails and phone numbers
- API keys for 25+ vendors, tokens, private keys, passwords and hashes
- Sensitive data inside base64, such as Kubernetes secrets, Terraform state
  and PowerShell commands
- Client names and codenames you add with `rules block`
- PDFs, images, video and audio are blocked by default

It is tested on realistic tool output, false-alarm cases and exact restore:
see [How it is tested](https://cspf-founder.github.io/redactproxy/security/threat-model.html#how-it-is-tested).

<a id="what-this-doesnt-protect"></a>

## Before you start

- Add client names and codenames with `rules block`, so the proxy knows
  them.
- Add client domains on endings that are also file types (`.ai`, `.sh`,
  `.do`) with `rules block --domain`.
- Name the folder after an engagement code, not the client: the agent
  sends the folder path in its system prompt.
- Keep sensitive details out of custom agent prompts. With OpenCode, use
  Chat Completions.
- Let the wizard write the agent's settings.
- Try it on sample data first with `redactproxy check`.

What is covered, and what to handle yourself, is in
[Coverage and limits](https://cspf-founder.github.io/redactproxy/security/gaps.html).

Found something that isn't on that page? Please open an
[issue](https://github.com/CSPF-Founder/redactproxy/issues), describing
the shape of the value rather than the value itself.
[SECURITY.md](SECURITY.md) covers what to report privately instead.

> Before you point this at sensitive data: `--debug-level` anything
> above `off` writes real values to `debug.log`.
> Leave it off unless you are actively debugging, and never share that
> file. See [Debug logging](#debug-logging).

## Documentation

The full manual is in [`docs/`](docs/src/SUMMARY.md), published at
<https://cspf-founder.github.io/redactproxy/>. The guides cover install
and your first engagement, the `rules` and `tokens` commands, Claude
Code and OpenCode configuration, providers, and the threat model. The
reference section documents the CLI, every detector category, the
placeholder shapes, and `rules.json`.

Start with
[Your first engagement](https://cspf-founder.github.io/redactproxy/quickstart.html).
Read [Coverage and limits](https://cspf-founder.github.io/redactproxy/security/gaps.html)
before you point this at sensitive data.

## Quick start

Download the binary for Linux, macOS or Windows from
[Releases](https://github.com/CSPF-Founder/redactproxy/releases/latest)
and put it on your `PATH`. Or, with Go installed:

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

If that comes back "command not found", the folder holding the binary
(`$GOPATH/bin` for `go install`) isn't on your `PATH`. See
[Install](https://cspf-founder.github.io/redactproxy/install.html).

Now set up an engagement:

```bash
cd /path/to/your/engagement-folder
redactproxy wizard --engagement eng-2026-014
```

The wizard first collects the client names and domains you always want
redacted. Then it asks which agent you will run (Claude Code, OpenCode,
both, or another), whether to block attachments and images (both blocked
by default, since their contents can't be redacted), whether to check
base64 text, and which provider the engagement talks to (real Claude,
z.ai, or another). It finishes by offering two things for this folder:

- a note explaining the placeholder shapes, in `CLAUDE.md` for Claude
  Code or `AGENTS.md` for OpenCode;
- the agent's settings: `.claude/settings.local.json` for Claude Code,
  `opencode.json` for OpenCode. They point the agent at the proxy and
  close the agent's own channels that go around it (see [Coverage and
  limits](https://cspf-founder.github.io/redactproxy/security/gaps.html#the-agents-non-proxied-traffic)).

It also warns if the folder you run it in is named after the client.
Claude Code sends that name in its [system
prompt](https://cspf-founder.github.io/redactproxy/security/gaps.html#the-messages-api-system-prompt),
which the proxy does not rewrite.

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

You can skip the wizard, but then add the note and the agent's settings
yourself. Without those settings, some of the agent's traffic goes around
the proxy. For OpenCode, see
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
redactproxy memory --update P   replace an older note in that file with the current one
redactproxy check [file]        show a file, or typed text, as the provider would see it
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
clear, even if they were tokenized before. Secrets found by the label
beside them, such as passwords, are the exception: once replaced, they
stay hidden when their category is disabled. Change those settings before
a conversation starts, not in the middle of one. See [Where rules do and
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
default. Every level above `off` writes real values to `debug.log`.
Treat the file like the engagement data itself and delete it when you're
done.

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
the working directory and the whole `AGENTS.md` into the [system
prompt](https://cspf-founder.github.io/redactproxy/security/gaps.html#the-messages-api-system-prompt),
which the proxy does not rewrite.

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
