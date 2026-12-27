# Threat model

This page states what redactproxy is designed to do, against what, and
under which assumptions. Read it with [Coverage and limits](./gaps.md), which is
the same subject entry by entry, with what to do about each.

## What it defends against

**One adversary: the model provider seeing sensitive data it has no need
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
| People | email addresses, phone numbers, Windows user names |
| Credentials | API keys for 25+ vendors, JWTs, bearer tokens, connection strings, private keys, password hashes |
| Financial and ID numbers | payment cards, IBANs, US social security numbers, Indian Aadhaar and PAN numbers |
| AD artifacts | machine account names, GPP `cpassword` values |

The full list is in [Detector categories](../reference/categories.md).

<a id="what-it-does-not-defend-against"></a>

## Scope

Add company names with `rules block` before you start. A name has no shape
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
4. **Detection goes by shape.** Values are found by their format, their
   label or the tool that printed them. Names need a `rules block` entry;
   see [Coverage and limits](./gaps.md).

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

**Tokens are built to stay clear of real values.** The fake IPv4 range is
RFC 2544 benchmarking space, US and Canadian phone placeholders use the
reserved 555-01XX range, Aadhaar placeholders start with a digit UIDAI
never issues, and most credential placeholders carry a `FAKE` marker. See
[Placeholder shapes](../reference/placeholders.md).

**Tokens cannot be reversed.** They are random or simply numbered, never
calculated from the real value. Some keep a useful part on purpose, such
as the last number of an IPv4 address; see
[Placeholder shapes](../reference/placeholders.md). Removing a mapping
and meeting the same value again gives a new token.

**No network, no telemetry, no persistence beyond the engagement
directory.** Detection is local regex matching with no model in the
loop. The proxy talks to exactly one upstream, the one you configured.

**Nothing else in the request changes.** The rewrite is surgical: only
matched spans change. Unchanged messages are sent byte for byte the same,
so prompt caching keeps working. When a value is recognised later, earlier
messages are updated too, so the model can see where it appears again.

**Only known API shapes are forwarded.** A request body is sent on only
when its path is an API the proxy has a walker for (Anthropic Messages,
OpenAI Chat Completions); anything else is refused. On Chat Completions
a field the walker does not recognize also refuses the request, so a new
provider feature cannot carry text past it unscanned.

## Scope boundaries

Four things to know about:

- **The agent's other traffic.** Only model requests go through the
  proxy. See
  [The agent's non-proxied traffic](./gaps.md#the-agents-non-proxied-traffic).
- **The Messages API `system` field.** It is checked but not rewritten.
  See [The Messages API system prompt](./gaps.md#the-messages-api-system-prompt).
- **HTTP headers.** They are passed on unchanged. See
  [HTTP headers](./gaps.md#http-headers).
- **Local files.** The proxy inspects API traffic, not your files. In
  your working directory it writes only the engagement marker, and reads
  the agent's settings and notes at startup to check them. Only the
  wizard and `redactproxy memory` write the agent files: `CLAUDE.md`,
  `.claude/settings.local.json`, `AGENTS.md` and `opencode.json`.

## How it is tested

Everything here except the public reports is in the repository and can be
run from a clone (see
[CONTRIBUTING.md](https://github.com/CSPF-Founder/redactproxy/blob/main/CONTRIBUTING.md)):

- **Realistic tool output.** A corpus modelled on nmap, whois, dig,
  gobuster and Metasploit output, with made-up targets, plus cases for
  Impacket, netexec, hashcat, SNMP and others. It also checks that one
  value gets the same placeholder across tools.
- **False-alarm cases.** Version numbers, file names, code, hashes, Git
  commits, certificates and images that must stay as they are.
- **Exact restore.** Every detector is run through the same checks: the
  value is gone from what is sent, comes back as it was, apart from letter
  case and formatting in a few types, and a second pass changes nothing.
  The same values are also tried inside JSON, log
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
- **Public pentest reports.** Measured by hand before a release; see
  below.

### Results

On 16 sample pentest reports published by security companies, version
1.0.1 hid:

- **all 404 IP addresses**
- **all 50 domains and hosts**
- **all 25 forms of the blocked company names**
- **all 56 email addresses**
- **all 58 MAC addresses**

In total, **622 of 631 values (98.6%)**. All 16 reports came back
exactly, or with only letter case changed.

| Type | Values | Hidden | Left |
|---|---|---|---|
| IP address | 404 | 404 | 0 |
| domain or host | 50 | 50 | 0 |
| MAC address | 58 | 58 | 0 |
| email | 56 | 56 | 0 |
| phone number | 26 | 24 | 2 |
| password | 7 | 3 | 4 |
| password hash | 4 | 2 | 2 |
| API key or token | 1 | 0 | 1 |
| company name | 25 | 25 | 0 |
| **Total** | 631 | 622 | 9 |

The values left were passwords without a label, and values partly blanked
out in the report or written in an unusual format. These reports hold few
secrets: passwords and keys are found by their label, their format or the
tool that printed them (see
[Detector categories](../reference/categories.md)).

Names of people, accounts and short hosts are not counted. Windows logins
such as `ACMEBANK\jdoe` are found on their own; add the others with
`rules block`.

Five more public reports were chosen before they were tried, and nothing
was changed because of them. There it hid 37 of 41 values: all 14 IP
addresses and all 10 domains and hosts. The four left were two partly
blanked passwords, an email address cut in two by a line break, and one
written with brackets.

The test used the default settings and block rules for the client: the
main word of its name, any other form of it, and its domain. It covers the
text of the reports, not their screenshots, and most of the values are IP
addresses. The reports are public, so you can run them through
`redactproxy check` yourself. Our list of expected values is not in the
repository.

| Report | Values | Hidden | Left |
|---|---|---|---|
| TCM Security, example 1 | 12 | 11 | 1 |
| TCM Security, example 2 | 3 | 3 | 0 |
| Vonahi vPenTest | 351 | 350 | 1 |
| Syslifters, Active Directory | 44 | 44 | 0 |
| PrimoConnect | 48 | 45 | 3 |
| Red Siege | 24 | 23 | 1 |
| Securitum, Eventory | 14 | 14 | 0 |
| Hack The Box, Inlanefreight | 29 | 28 | 1 |
| Vonahi vPenTest, gray box | 50 | 50 | 0 |
| RMA Security | 12 | 10 | 2 |
| TrustFoundry | 6 | 5 | 1 |
| OffSec, exam report | 11 | 11 | 0 |
| OffSec, MegaCorp One | 12 | 11 | 1 |
| OffSec, PWK example | 4 | 4 | 0 |
| Secure Ideas, Juice Shop | 4 | 4 | 0 |
| TCM Security, internal 2025 | 7 | 7 | 0 |

## Reporting a leak

"This real value reached the model unredacted" is a bug in a detector.
It goes in the public [issue
tracker](https://github.com/CSPF-Founder/redactproxy/issues), described
by the shape of the value rather than the value itself.
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
lists what to report privately instead: findings where the proxy itself
is the way in, such as code execution from a body it parses, a way to
bind beyond loopback without `--allow-non-loopback`, or a web page
reading real values back out of it.
