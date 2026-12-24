# Introduction

### The model does the work. Your sensitive data stays home.

redactproxy is a local, two-way redaction proxy for AI coding agents:
[Claude Code](https://claude.com/claude-code),
[OpenCode](https://opencode.ai), or any other agent that talks to its
provider over the Anthropic Messages API or the OpenAI Chat Completions
API. It sits between the agent and the provider (Claude, z.ai, or
another): on the way out it replaces sensitive data (domains, IPs,
emails, credentials, and more) with stable fake values, and on the way
back it puts the real ones in again. The model works with the fakes, not the
real values they replace. Your tool calls still run against real
infrastructure.

The proxy rewrites API traffic and nothing else: it adds no prompts and
restricts no tools. The setup wizard is separate and optional. It points
the agent at the proxy, adds settings that stop it sending data around the proxy,
and appends a short note about placeholders to `CLAUDE.md` or
`AGENTS.md`; you can review or skip each. The proxy listens on
loopback only, and refuses any other address unless you explicitly pass
`--allow-non-loopback`. There is no
telemetry, no sync, and no backup: everything it stores stays on the
machine you run it on.

## What it protects

- **Proven on real reports:** on 16 public sample pentest reports,
  version 1.0.0 hid all 404 IP addresses, all 50 domains and hosts, and
  all 25 forms of the blocked client names: 616 of 631 values in total
  ([results](./security/threat-model.md#results))
- Domains, hostnames, IP and MAC addresses, emails and phone numbers
- API keys for 25+ vendors, tokens, private keys, passwords and hashes
- Sensitive data inside base64, such as Kubernetes secrets, Terraform state
  and PowerShell commands
- Client names and codenames you add with `rules block`
- PDFs, images, video and audio are blocked by default

What is covered, and what to handle yourself, is in
[Coverage and limits](./security/gaps.md).

## Who this manual is for

Pentesters, consultants and anyone doing sensitive work who wants to use
an AI coding agent without client or internal data reaching the model
provider.

**Getting started** takes you from install to a working engagement.
**Running an engagement** covers the day-to-day: adding rules, fixing a
bad mapping mid-session, setting up Claude Code, OpenCode or another
agent, pointing an engagement at a different provider.
**Security** is the part worth reading before you point this at
sensitive data: what it covers, what to handle yourself, and how to treat
the debug log, which holds real values. **Reference** holds the command line, the detector
categories, the placeholder shapes, and the troubleshooting list.

If you just want it running, start with [Install](./install.md).

## Background

Point an AI coding agent at a live engagement and everything ends up in
the model: client domains, internal hostnames, credentials out of a
config dump, employee emails, the client's own name. Almost none of it
has any reason to leave your machine. The model doesn't need the real
hostname to reason about a finding. It needs one that stays the same
every time it sees it.

That stability is the whole design. A given real value always maps to
the same fake one for the life of an **engagement** (one client
project), so the model can still work out that two hosts belong to the
same organization without ever seeing which organization. Each engagement
keeps its own storage and shares nothing with the others.

The redaction is two-way and it happens in the right order. Real values
go out as placeholders, and the placeholders in the model's reply are
swapped back to real values before the reply reaches the agent. So a
shell command the model writes against a placeholder hostname runs
against the real one, every time it runs, not just the first.

> [!WARNING]
> **Authorised testing only.** This is a tool for testers working under
> an engagement. It reduces what a model provider sees; it does not
> grant permission to test anything. You remain responsible for the
> scope you work in and for the data you handle.

## What "token" and "engagement" mean here

"Token" throughout this manual means a redaction placeholder, not the
unit an LLM's context window is measured in. An **engagement** is one
client project, with its own token store, its own rules, and its own
choice of upstream provider.

## Disclaimer

Examples here use synthetic values chosen so they can never collide with
anything real. `XYZCorp` is not a real customer, and
`xyzcorp-fixture.internal` can never be registered by anyone: `.internal`
is permanently reserved for private use and will never be delegated as a
public TLD. Client addresses come from RFC 1918 private space, which is
never publicly routable, and the placeholders they are replaced with come
from the RFC 2544 benchmarking range redactproxy mints its own IPv4
tokens in.

Note that the reserved-for-documentation names, `example.com` and the
[RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) address ranges, are
deliberately **not** used here. redactproxy excludes them from
redaction on purpose (see
[Detector categories](./reference/categories.md#what-is-deliberately-not-detected)),
so an example built on them would show a redaction that never happens.

Nothing in this documentation describes a real target or a real
engagement.
