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

**Why redactproxy:**

- **Two-way:** commands run against the real targets
- **Stable:** the model can see that hosts belong together and that a
  password is reused
- **Knows pentest tools:** finds passwords where netexec, Impacket, hydra,
  mimikatz and others print them
- **Fails closed:** a request it cannot check is refused
- **Free and open source**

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
  version 1.0.1 hid 622 of 631 values, including all 404 IP addresses and
  all 50 domains and hosts ([results](./security/threat-model.md#results))
- Domains, hostnames, IP and MAC addresses, emails and phone numbers
- API keys for 25+ vendors, tokens, private keys, passwords and hashes
- Sensitive data inside base64, such as Kubernetes secrets, Terraform state
  and PowerShell commands
- Company names and codenames you add with `rules block`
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

Every name, address and secret in this manual is made up.
