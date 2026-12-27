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
the model provider. Free and open source.

The agent runs netexec and nmap, and gets this output:

```text
SMB  10.20.4.11  445  DC01  [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:xyzcorp-fixture.com)
SMB  10.20.4.11  445  DC01  [+] xyzcorp-fixture.com\svc_backup:Harbor!Lamp42
Nmap scan report for files.xyzcorp-fixture.com (10.20.4.27)
445/tcp open  microsoft-ds
```

The provider sees this instead:

```text
SMB  198.18.0.11  445  DC01  [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:tokbff5a83f11cccb17.com)
SMB  198.18.0.11  445  DC01  [+] tokbff5a83f11cccb17.com\account-fa6719140f5f:FAKE-PASSWORD-e10d57a409ae15e0ed5e48a2
Nmap scan report for files.tokbff5a83f11cccb17.com (198.18.0.27)
445/tcp open  microsoft-ds
```

The model can still see that both hosts are on one network and belong to
one organization, and that the login worked.

- **Proven on real reports:** on 16 public sample pentest reports,
  version 1.0.1 hid all 404 IP addresses, all 50 domains and hosts, all
  56 email addresses and all 25 forms of the blocked company names: 622 of
  631 values in total ([results](https://cspf-founder.github.io/redactproxy/security/threat-model.html#results))
- **Two-way:** commands run against the real targets, because real values
  are put back before a tool runs
- **Stable:** in one engagement, the same value always gets the same
  placeholder
- **Shows password reuse:** once a password is recognised, it is hidden
  everywhere with one placeholder, also in earlier messages
- **Knows pentest tools:** finds passwords where netexec, Impacket,
  evil-winrm, curl, mysql, xfreerdp and sshpass print them
- **Fast:** adds about 19 ms to a Claude Code request
- **See it first:** `redactproxy check` shows a file as the provider would
  see it
- **Uses the sign-in you already have** with Claude Code
- **Rules while you work:** a new rule applies within seconds
- **Runs on your machine:** no telemetry, no sync, no cloud service
- **Fails closed:** if redaction fails, the request is not sent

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
**engagement** (one client project). Each engagement keeps its own storage
and shares nothing with the others. "Token" here means a redaction
placeholder, not the unit an LLM's context window is measured in.

The proxy rewrites the API traffic and nothing else: it adds no prompts
and restricts no tools. It listens on your own machine only.

## What it protects

- Domains, hostnames, IP and MAC addresses, emails and phone numbers
- API keys for 25+ vendors, tokens, private keys, passwords and hashes
- Windows logins (`ACMEBANK\jdoe`), payment cards, IBANs and labelled US
  social security numbers
- Sensitive data inside base64, such as Kubernetes secrets, Terraform state
  and PowerShell commands
- Company names and codenames you add with `rules block`
- PDFs, images, video and audio are blocked by default

It works with Claude Code, OpenCode and other agents on the Anthropic
Messages or OpenAI Chat Completions API.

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
make install        # builds into $(go env GOPATH)/bin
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

The wizard first collects the company names and domains you always want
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

Then, in the same folder:

```bash
redactproxy      # terminal 1
claude           # terminal 2, or `opencode`; the wizard already pointed it at the proxy
```

[Your first engagement](https://cspf-founder.github.io/redactproxy/quickstart.html)
goes through each step, also without the wizard.

<a id="what-this-doesnt-protect"></a>

## Before you start

- Add company names and codenames with `rules block`, so the proxy knows
  them.
- Add client domains on endings that are also file types (`.ai`, `.sh`,
  `.do`) with `rules block --domain`.
- Name the folder after an engagement code, not the client: the agent
  sends the folder path in its system prompt.
- Keep sensitive details out of custom agent prompts. With OpenCode, use
  Chat Completions.
- Let the wizard write the agent's settings.
- Try it on sample data first with `redactproxy check`.

## Links

- [The manual](https://cspf-founder.github.io/redactproxy/)
- [Coverage and limits](https://cspf-founder.github.io/redactproxy/security/gaps.html):
  what is covered, and what to handle yourself
- [Rules](https://cspf-founder.github.io/redactproxy/rules.html),
  [providers](https://cspf-founder.github.io/redactproxy/providers.html) and the
  [command line](https://cspf-founder.github.io/redactproxy/reference/cli.html)
- [Issues](https://github.com/CSPF-Founder/redactproxy/issues): describe
  the shape of a value rather than the value itself.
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
