# Threat model

This page states what redactproxy is designed to do, against what, and
under which assumptions. Read it with [Coverage and limits](./gaps.md), which is
the same subject entry by entry, with what to do about each.

## What it defends against

**One adversary: the model provider seeing client data it has no need
to see.** Not an attacker on your network, not a malicious client, not a
compromised host. A tester using an AI coding agent on a live engagement
produces API traffic full of client-identifying material that has no
reason to leave the machine, and the model does not need any of it to be
useful.

Concretely, redactproxy is designed to keep these off the wire:

| Category | Examples |
|---|---|
| Client identity | company names, trading names, product names, codenames |
| Network identity | domains, hostnames, IPv4/IPv6 addresses, MAC addresses |
| People | email addresses, phone numbers |
| Credentials | API keys for 25+ vendors, JWTs, bearer tokens, connection strings, private keys, password hashes |
| Regional PII | Indian Aadhaar and PAN numbers |
| AD artifacts | machine account names, GPP `cpassword` values |

The full list is in [Detector categories](../reference/categories.md).

<a id="what-it-does-not-defend-against"></a>

## Scope

Add client names with `rules block` before you start. A name has no shape
to detect.

It is **not** a data loss prevention system, a network control, or a
sandbox. The proxy has no opinion about what the agent does, restricts
no tools and adds no prompts: it edits API traffic and nothing else.
What the wizard writes into the agent's own files is listed under
[Scope boundaries](#scope-boundaries) below.

It is also not a defense against you. Anyone who can run the binary can
read `tokens.db` and see every mapping. The point is to control what
reaches a third party, not to withhold anything from the operator.

## Assumptions it makes

1. **The host is trusted.** Real values live on it, in `tokens.db` and
   in the agent's own transcripts. Compromise of the host defeats
   everything here.
2. **Loopback is trusted.** By default the proxy binds loopback only and
   refuses to start on any other address, including the bare `:8787`
   shorthand. Any local process that can reach the port can send it
   traffic. A web page in your browser is not such a process: requests
   whose `Host` is a DNS name you did not list with `--allow-host`, or
   that carry a foreign `Origin`, are refused, which closes DNS
   rebinding and cross-origin requests. `--allow-non-loopback` lifts the
   loopback-only restriction, and with it this assumption (the `Host`
   and `Origin` checks still apply): the proxy has no authentication and detokenizes
   every response, so every host that can reach the port is then as
   trusted as a local process. The flag logs a warning for that reason,
   and running with it means you take on securing the network path.
3. **The upstream connection is TLS.** The proxy terminates TLS to the
   upstream. A vulnerability in Go's `net/http` or `crypto/tls` is
   treated as a finding about this tool, which is why `go.mod` pins a
   patch-level Go version and CI runs `govulncheck`.
4. **Detection is regex-based, so coverage is shape-based.** Anything
   without a recognizable shape needs a rule. This is the largest
   assumption and the source of most entries in
   [Coverage and limits](./gaps.md).

## Design properties you can rely on

**Fail closed.** Anything on the request path that cannot finish its job
returns an error rather than passing bytes through. A malformed body, a
detector that errors, a token store that cannot commit: all fail the
request. An unredacted forward is the one outcome this project treats as
worse than a broken request.

That extends to inputs designed to slip past. A body that is not valid
JSON is rejected rather than forwarded untouched, because a lenient
parser would otherwise report "nothing to redact" for a body that was
never parsed. Invalid UTF-8 inside a string is rejected for a related
reason: a real value sliced out of it would corrupt whatever it was
later substituted back into.

**Tokens cannot be confused with real values.** Every placeholder shape
is built so that it cannot collide with something real: the
fake IPv4 range is RFC 2544 benchmarking space, phone placeholders use
the reserved 555-01XX exchange, Aadhaar placeholders start with a digit
UIDAI never issues, and credential placeholders embed `FAKE` in a
position where a real value can only carry hex. See
[Placeholder shapes](../reference/placeholders.md).

**Tokens carry no information about the value.** They are drawn from
`crypto/rand`, not derived from the real value. There is nothing in a
placeholder to reverse, and nothing that leaks through the mapping
itself. This is also why removing a mapping and re-encountering the same
value mints a different placeholder.

**No network, no telemetry, no persistence beyond the engagement
directory.** Detection is local regex matching with no model in the
loop. The proxy talks to exactly one upstream, the one you configured.

**Nothing else in the request changes.** The rewrite is surgical: only
matched spans change, and every other byte including JSON key order is
preserved, so the provider's prompt caching is unaffected.

**Only known API shapes are forwarded.** A request body is sent on only
when its path is an API the proxy has a walker for (Anthropic Messages,
OpenAI Chat Completions); anything else is refused. On Chat Completions
a field the walker does not recognize also refuses the request, so a new
provider feature cannot carry text past it unscanned.

## Scope boundaries

Four things sit outside the proxy entirely and are worth naming
explicitly, because they look like they should be covered:

- **The agent's other traffic.** For Claude Code: feature flags, token
  refresh, and the `WebFetch` preflight do not go through
  `ANTHROPIC_BASE_URL` at all. For OpenCode: session sharing, other
  providers, and web search. What configuration can close, the wizard
  closes. See [Configuring Claude Code](../claude-code.md) and
  [Configuring OpenCode](../opencode.md).
- **The Messages API `system` field.** It is checked but not rewritten.
  With Claude Code the proxy warns you and sends it; other agents are
  refused if client data is found. An agent such as OpenCode puts project
  text there on the Messages API. See
  [Coverage and limits](./gaps.md#the-messages-api-system-prompt).
- **HTTP headers.** Forwarded verbatim, never inspected. This is what
  makes credential passthrough work; it also means anything you put in a
  header is not redacted.
- **Local files.** The proxy inspects API traffic, not your files. In
  your working directory it writes only the engagement marker, and reads
  the agent's settings and notes at startup to check them. Only the
  wizard and `redactproxy memory` write the agent files: `CLAUDE.md`,
  `.claude/settings.local.json`, `AGENTS.md` and `opencode.json`.

## How it is tested

Everything here is in the repository and can be run from a clone (see
[CONTRIBUTING.md](https://github.com/CSPF-Founder/redactproxy/blob/main/CONTRIBUTING.md)):

- **Realistic tool output.** A corpus modelled on nmap, whois, dig,
  gobuster and Metasploit output, with made-up targets, plus cases for
  Impacket, netexec, hashcat, SNMP and others. It also checks that one
  value gets the same placeholder across tools.
- **False-alarm cases.** Version numbers, file names, code, hashes, Git
  commits, certificates and images that must stay as they are.
- **Exact restore.** Every detector is run through the same checks: the
  value is gone from what is sent, comes back as it was, and a second
  pass changes nothing. The same values are also tried inside JSON, log
  lines, URLs and HTML.
- **Streaming.** Replies are cut at every position, one character at a
  time, and must come back as if they had arrived whole.
- **Failure.** A detector or store that fails must block the request, and
  a process killed in the middle of a write must not lose a mapping.
- **Fuzzing.** Fuzz targets for detection, request walking, streaming,
  rules and storage. Their saved inputs run with every test run; the open
  search is `make fuzz`, and a CI job.
- **Race tests.** CI runs all tests under Go's race detector on every
  change.

## Reporting a leak

"This real value reached the model unredacted" is a bug in a detector.
It goes in the public [issue
tracker](https://github.com/CSPF-Founder/redactproxy/issues), described
by the shape of the value rather than the value itself.
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
lists what to report privately instead: findings where the proxy itself
is the way in, such as code execution from a body it parses, a way to
bind beyond loopback without `--allow-non-loopback`, or another local
process reading real values back out of it.
