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

**Tokens are built to stay clear of real values.** The fake IPv4 range is
RFC 2544 benchmarking space, US and Canadian phone placeholders use the
reserved 555-01XX range, Aadhaar placeholders start with a digit UIDAI
never issues, and most credential placeholders carry a `FAKE` marker. See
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
- **Public pentest reports.** Measured by hand before a release; see
  below.

### Results

On 16 sample reports that security companies have published, version
1.0.0 hid **613 of 628 values (97.6%)** of the types it looks for.

> [!NOTE]
> These numbers are an example, not a promise for your data. The best
> defence is to give the agent less: share only the files and output it
> needs for the task.

| Type | Values | Hidden | Left |
|---|---|---|---|
| IP address | 404 | 404 | 0 |
| domain or host | 50 | 50 | 0 |
| MAC address | 58 | 57 | 1 |
| email | 56 | 53 | 3 |
| phone number | 26 | 23 | 3 |
| password | 7 | 2 | 5 |
| password hash | 4 | 2 | 2 |
| API key or token | 1 | 0 | 1 |
| client name | 22 | 22 | 0 |
| **Found automatically** | 628 | 613 | 15 |
| person name (needs a block rule) | 37 | 0 | 37 |
| account name (needs a block rule) | 26 | 0 | 26 |
| short host name (needs a block rule) | 14 | 0 | 14 |

**Setup.** Default settings, with two block rules, as the wizard adds
them: the client's name and its domain. The reports are samples that can
be downloaded and that name their client; those that only say "Client"
were left out. The values in each were listed by hand before the proxy
was run on it, with two corrections since. Every report chosen is in the
table below.

**What was missed:**

- five passwords written in a sentence or a note, without a label;
- two password hashes in output that was partly blanked out;
- three Gmail addresses. Addresses at Gmail and Outlook are not replaced;
  add those you know with `rules block`;
- three phone numbers: two UK ones without `+44`, and one written as
  `+48 (12) ...`;
- a MAC address with a digit missing, and a token in a URL.

**What was replaced without need:** 109 other values were replaced, nearly
all of them public websites in lists of references. They are put back in
the reply.

**Exact restore:** 7 of 16 reports came back exactly, and 7 more but for letter
case. In the other two, a phone number lost its spaces, and a version
number (`+20210922.102044`) was taken for a phone number and lost its dot.
See [Values restored in another form](../reference/detection-details.md#values-restored-in-another-form).

**How to read this:**

- It covers the text of the reports, not their screenshots.
- 401 of the values come from the two Vonahi reports, most of them IP
  addresses. Without those two, 213 of 227 values (93.8%) were hidden.
- The reports hold only seven passwords, and five were missed. Add the
  passwords you know with `rules block`.
- People's names, account names and host names without a dot have no shape
  to find. None was hidden, because no rule was added for them.
- Values the proxy skips on purpose, such as `example.com`, are not
  counted.
- Other data will give other results. Try yours with
  `redactproxy check`.

| Report | Values | Hidden | Left |
|---|---|---|---|
| [TCM Security, example 1](https://raw.githubusercontent.com/hmaverickadams/TCM-Security-Sample-Pentest-Report/5ecd5c752551d0b022bdd27ce436fc0f57dd9cbf/Demo%20Company%20-%20Security%20Assessment%20Findings%20Report.docx) | 12 | 11 | 1 |
| [TCM Security, example 2](https://raw.githubusercontent.com/hmaverickadams/TCM-Security-Sample-Pentest-Report/5ecd5c752551d0b022bdd27ce436fc0f57dd9cbf/TCMS%20-%20Demo%20Corp%20-%20Findings%20Report%20-%20Example%202.docx) | 3 | 3 | 0 |
| [Vonahi vPenTest](https://help.vonahi.kaseya.com/help/Content/Resources/PDFs/technical-report.pdf) | 351 | 350 | 1 |
| [Syslifters, Active Directory](https://docs.sysreptor.com/assets/reports/Demo-Report-Syslifters.pdf) | 44 | 44 | 0 |
| [PrimoConnect](https://raw.githubusercontent.com/juliocesarfort/public-pentesting-reports/df4fe26d98b0e2fd83c4247a9cc24db192b2ffcb/PrimoConnect/SAMPLE%2BSecurity%2BTesting%2BFindings.pdf) | 48 | 43 | 5 |
| [Red Siege](https://raw.githubusercontent.com/juliocesarfort/public-pentesting-reports/df4fe26d98b0e2fd83c4247a9cc24db192b2ffcb/Red%20Siege/RedSiege-SampleReport.pdf) | 23 | 22 | 1 |
| [Securitum, Eventory](https://raw.githubusercontent.com/juliocesarfort/public-pentesting-reports/df4fe26d98b0e2fd83c4247a9cc24db192b2ffcb/Securitum/enventory-sample-pentest-report.pdf) | 14 | 13 | 1 |
| [Hack The Box, Inlanefreight](https://pentestreports.com/files/reports/hackthebox/sample-penetration-testing-report-template.pdf) | 29 | 27 | 2 |
| [Vonahi vPenTest, gray box](https://help.vonahi.kaseya.com/help/Content/4-Features/GreyBox%20Sample%20Technical%20Report.pdf) | 50 | 50 | 0 |
| [RMA Security](https://rma3.pages.dev/rma-sample-pentest-report.pdf) | 12 | 10 | 2 |
| [TrustFoundry](https://raw.githubusercontent.com/juliocesarfort/public-pentesting-reports/df4fe26d98b0e2fd83c4247a9cc24db192b2ffcb/TrustFoundry/TrustFoundry%20-%20Sample%20-%20Application%20Penetration%20Test%20-%20v1.0.pdf) | 6 | 5 | 1 |
| [OffSec, exam report](https://docs.sysreptor.com/assets/reports/OffSec-OSCP-Exam-Report.pdf) | 11 | 11 | 0 |
| [OffSec, MegaCorp One](https://www.offsec.com/reports/sample-penetration-testing-report.pdf) | 12 | 11 | 1 |
| [OffSec, PWK example](https://www.offsec.com/pwk-online/PWK-Example-Report-v1.pdf) | 4 | 4 | 0 |
| [Secure Ideas, Juice Shop](https://raw.githubusercontent.com/juliocesarfort/public-pentesting-reports/df4fe26d98b0e2fd83c4247a9cc24db192b2ffcb/SecureIdeas/SecureIdeas_SampleReport_2020.pdf) | 4 | 4 | 0 |
| [TCM Security, internal 2025](https://tcm-sec.com/wp-content/uploads/2025/10/TCM-Internal-Penetration-Test-Sample-Report.pdf) | 5 | 5 | 0 |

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
