# Command line

```text
redactproxy [flags]             start the proxy
redactproxy wizard [flags]      interactive engagement setup, start here
redactproxy rules <subcommand>  show | validate | enable | disable | block | allow | remove
                                attachments | images | video | audio
redactproxy tokens <subcommand> show | remove, against already-minted tokens
redactproxy memory [--write P]  print (or append) the placeholder note for CLAUDE.md or AGENTS.md
redactproxy memory --update P   replace an older note in that file with the current one
redactproxy check [file]        show a file, or typed text, as the provider would see it
redactproxy version             print the build this binary was made from
```

Every subcommand takes `-h`.

> [!IMPORTANT]
> **Subcommands come before flags, and flags come before values.** Go's
> flag parser stops at the first non-flag argument, so
> `redactproxy --engagement foo rules show` would start a live proxy
> rather than run a read-only command, and
> `rules block xyzcorp-fixture.internal --domain` would treat
> `--domain` as a second positional argument. Both are caught and
> explained rather than silently doing the wrong thing. The correct
> order is `redactproxy rules block --domain xyzcorp-fixture.internal`.

## Shared flags

`--engagement` and `--data-dir` are accepted by the proxy, `wizard`, and
every `rules` and `tokens` subcommand.

| Flag | Default | Meaning |
|---|---|---|
| `--engagement` | from `.redactproxy-engagement` | engagement name; remembered per-folder after the first explicit use |
| `--data-dir` | `$HOME/.redactproxy` | base directory for engagement data |

## `redactproxy` (start the proxy)

| Flag | Default | Meaning |
|---|---|---|
| `--listen` | `127.0.0.1:8787` | address to listen on; loopback only unless `--allow-non-loopback` is given |
| `--allow-non-loopback` | `false` | allow a non-loopback `--listen`; logs a warning; see below |
| `--extended-ipv4-pool` | `false` | continue IPv4 placeholders in `240.0.0.0/8` after the 512 in `198.18.0.0/15` are used; see [Placeholder shapes](./placeholders.md) |
| `--allow-unscanned-system` | `false` | for agents other than Claude Code: send a Messages request whose system prompt holds something the proxy would redact, instead of refusing it. From Claude Code such a request is sent anyway, with a warning; see [Coverage and limits](../security/gaps.md#the-messages-api-system-prompt) |
| `--allow-host` | none | comma-separated DNS names the agent may use to reach the proxy; see below |
| `--upstream` | `upstream.txt`, else `https://api.anthropic.com` | the API base URL to proxy to |
| `--disable` | none | comma-separated categories to disable for this run only |
| `--debug-level` | `off` | `off`, `new`, `replacements`, `full`; see [Debug logging](../security/debug-logging.md) |
| `--debug-log-max-mb` | `10` | size at which `debug.log` is gzipped and restarted; `0` uses the default |
| `--max-body-mb` | `64` | maximum request/response body this proxy will buffer; `0` uses the default |
| `--max-concurrent` | `16` | maximum requests actively buffering a body at once (more wait up to 30 seconds, then get a `503`); `0` uses the default |

`--listen` is validated as loopback at startup. `127.0.0.1`, `::1` and
`localhost` are accepted; anything else, including the bare `:8787`
shorthand (it genuinely binds every interface), is **refused** unless
`--allow-non-loopback` is also given. With that flag the proxy binds
where asked, and warns at startup and again in its "running" banner: it
has no authentication, so anyone who can reach the port can read the
engagement's real values back out of it. See
[Running the agent on another machine](../engagements.md#running-the-agent-on-another-machine).

Every request's `Host` header must be `localhost`, an IP address, or a
name listed in `--allow-host`; anything else gets a `403`. So does a
request carrying a web page's `Origin`. This stops a page open in your
browser from reaching the proxy (DNS rebinding, or a cross-origin
request). Agents that connect by IP address, loopback or LAN, are not
affected. Only an agent that reaches the proxy by DNS name needs the
flag, for example `--allow-host buildbox.lan`.

`--upstream` must be absolute and use `http` or `https`. An explicit
value wins over the engagement's persisted one for that run only.

At startup the proxy checks the folder's agent settings and prints what
it finds: whether Claude Code (`.claude/settings.local.json`) or OpenCode
(`opencode.json`, `opencode.jsonc`) is set up for it, any Claude Code
hardening that is missing, anything in OpenCode's config that lets
requests go around the proxy, OpenCode's web search being on, OpenCode
on the Messages API, and a folder name that matches a block rule. See
[Configuring Claude Code](../claude-code.md#the-startup-warning) and
[Configuring OpenCode](../opencode.md#the-startup-check).

`--disable` merges with `rules.json`'s own disabled list rather than
replacing it, and stays in effect across rule reloads for the life of
the process. For a persisted change use `rules disable`.

Ctrl-C or `SIGTERM` shuts down gracefully, with a 10 second window for
in-flight requests.

While it runs, the terminal is also a console: see
[Tokens and the live console](../tokens.md#the-live-console).

## `redactproxy wizard`

```bash
redactproxy wizard [--engagement NAME] [--data-dir DIR] [--listen ADDR] [--prompt-reminder]
```

`--listen` is the address written into the agent's settings, so it must
match the one you start the proxy with. It needs a host and a port from
1 to 65535; the wizard refuses anything else before asking a question.

Interactive setup. In order, it:

1. collects customer names and domains;
2. asks which agent you will run: Claude Code, OpenCode, both, or
   another;
3. asks whether to block file attachments and images, and for anything
   but Claude Code alone, video and audio;
4. asks whether to check base64 text;
5. asks which provider the engagement talks to (and, for z.ai, your key,
   and for OpenCode which API and which kind of key);
6. offers the placeholder note (`CLAUDE.md` for Claude Code, `AGENTS.md`
   for the others);
7. offers to write the agent's settings (`.claude/settings.local.json`,
   `opencode.json`), or for anything it does not configure, prints the
   values to enter by hand.

See [Your first engagement](../quickstart.md) for a walk-through.

`--listen` here does not start anything. It is the address written into
the settings files, so it must match what you actually start the proxy
with.

The wizard also asks whether to add a per-prompt reminder, defaulting
to no; `--prompt-reminder` answers yes without asking. It is a Claude
Code hook in the settings file that repeats a one-line reminder of the
placeholder rules on every prompt. See
[Configuring Claude Code](../claude-code.md#the-prompt-reminder-hook).

With no `--engagement` and no folder marker, the wizard offers a picker
over existing engagements rather than erroring the way non-interactive
commands do. Typing a name that already exists asks for confirmation
first, since accidental reuse is how two clients end up in one token
store.

Safe to re-run at any time, including against a running engagement.

## `redactproxy rules`

```bash
redactproxy rules show     [--engagement NAME] [--data-dir DIR]
redactproxy rules validate [--engagement NAME] [--data-dir DIR]
redactproxy rules enable   [flags] <category>
redactproxy rules disable  [flags] <category>
redactproxy rules block    [flags] [--regex] [--domain] [--label WORD] [--force] [--note "..."] <value>
redactproxy rules allow    [flags] [--regex] [--note "..."] <value>
redactproxy rules remove   [flags] <value>
redactproxy rules attachments [flags] allow|block
redactproxy rules images      [flags] allow|block
redactproxy rules video       [flags] allow|block
redactproxy rules audio       [flags] allow|block
```

| Flag | Applies to | Meaning |
|---|---|---|
| `--regex` | `block`, `allow` | treat the value as a regular expression |
| `--domain` | `block` | value is a base domain; give it structure-preserving treatment everywhere it appears |
| `--label` | `block` | a word that says what the value is, such as `name`; the placeholder shows it, so it is sent to the provider. See [Adding a label](../rules.md#adding-a-label) |
| `--force` | `block` | add a value of one or two characters without asking |
| `--note` | `block`, `allow` | note explaining why the entry exists |

`block` matches case-insensitively as a substring. A literal `allow`
entry matches the exact value only, except that a domain also covers the
hosts under it. A `--regex` value, on either, is used as written:
unanchored, and case-sensitive unless it starts with `(?i)`. Anchor an
allow regex at both ends.
`--domain` is refused on `allow`. An allow entry always overrides a block entry for the
same value, so adding a value already in the other list is refused.

`enable`/`disable` take a category (`cloud.aws`) or a bare category
prefix (`cloud`, which toggles every subcategory under it).

`attachments`, `images`, `video` and `audio` set whether a request
carrying that kind of media is refused. All four block by default, also
when never set. See
[Attachments, images, video and audio](../rules.md#attachments-images-video-and-audio).

Changes reach a running proxy within about two seconds. Full detail in
[Rules](../rules.md).

## `redactproxy tokens`

```bash
redactproxy tokens show   [--engagement NAME] [--data-dir DIR]
redactproxy tokens remove [--engagement NAME] [--data-dir DIR] <real-value>
```

Operates on already-minted mappings. `remove` takes the **real** value,
not the placeholder, and only forgets that one mapping: it does not stop
future redaction.

Both need the proxy **not** running for that engagement, since only one
process can hold `tokens.db` open. Type `show` or `remove <value>` into
the running proxy's own terminal instead. See
[Tokens](../tokens.md).

## `redactproxy memory`

```bash
redactproxy memory                       # print the snippet
redactproxy memory --write ./CLAUDE.md   # append it for Claude Code
redactproxy memory --write ./AGENTS.md   # or for OpenCode and most other agents
redactproxy memory --update ./CLAUDE.md  # replace an older note with the current one
```

Prints the note that explains placeholder shapes to the model.
`--write` appends, creating the file if needed, and is idempotent: a
file that already has the note is left unchanged, and the command says
so if that note is an older one.

`--update` replaces only the note's own section and leaves the rest of
the file as it is. If the section was edited by hand, it shows the
difference and asks first; pressing Enter keeps yours. The wizard offers
the same update.

Put it in the engagement folder's own file, not a user-level one
(`~/.claude/CLAUDE.md`, `~/.config/opencode/AGENTS.md`). See
[the CLAUDE.md note](../claude-code.md#the-claudemd-note).

## `redactproxy check`

```bash
redactproxy check scan.txt
cat scan.txt | redactproxy check --diff
redactproxy check                        # type or paste the text
```

Prints a file, or stdin, as the provider would see it, then a count of
the values replaced by type. Use it to try a real file against your
rules before an engagement, or to see why something was or wasn't
replaced. Nothing is sent anywhere.

| Flag | Default | Meaning |
|---|---|---|
| `--engagement`, `--data-dir` | this folder's | whose rules to use; in a folder without an engagement, the built-in detectors alone |
| `--diff` | `false` | print only the lines that change, before and after; the "before" lines hold the real values |

Without a file, paste the text into the terminal and press Ctrl-D to end
it (on Windows, Ctrl-Z and then Enter). The result follows under "Would
be sent:". A terminal takes at most 4,095 characters of one line (1,023
on macOS) and drops the rest; `check` warns when a line may have been cut
off. Save long lines to a file and check the file.

Try it with a real-looking domain such as `acmebank.com`. Reserved
documentation names are left as they are, and `check` says so.

It works on a temporary token store, so it can run next to the proxy and
uses up no placeholders; the placeholders it prints are not the ones the
proxy uses. The output can still hold sensitive data: only what a detector
or a rule finds is replaced.

## `redactproxy version`

```bash
redactproxy version
```

Prints the build the binary was made from, and works from any directory
without an engagement being resolvable. Include it in bug reports.

## Build targets

From a clone:

```bash
make build   # bin/redactproxy for the current platform
make test    # go test ./...
make race    # go test -race -count=1 ./...
make vet     # go vet ./...
make lint    # golangci-lint (installed separately)
make check   # vet + race, run this before calling anything done
make fuzz    # exploratory fuzzing, 60s per target
make dist    # cross-compiled binaries (linux/darwin/windows, amd64/arm64)
make install # build into $(go env GOPATH)/bin
```

Requires Go 1.26.6 or newer. See CONTRIBUTING.md to work on the code.
