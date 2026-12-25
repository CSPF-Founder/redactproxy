# Engagements and storage

An **engagement** is one client project. It owns a token store, a rule
set, and a choice of upstream provider, and it shares none of them with
any other engagement.

Engagement names are 1 to 64 characters of letters, digits, underscore
and hyphen. No dots, no slashes: an engagement name becomes a directory
name, and anything that could climb out of the data directory is
rejected rather than sanitized.

## Where the data lives

Each engagement is a self-contained directory under a base data
directory, `$HOME/.redactproxy` by default or wherever `--data-dir`
points:

```text
$HOME/.redactproxy/
└── engagements/
    └── eng-2026-014/
        ├── tokens.db      # real <-> fake mapping (bbolt), persists across runs
        ├── rules.json     # enabled categories, block/allow entries, media settings
        ├── upstream.txt   # this engagement's API provider, if not Anthropic (never a key)
        └── debug.log      # opt-in only, contains REAL values when enabled
```

The directory is created with mode `0700` and the files inside it with
`0600`.

None of this is sent anywhere. There is no telemetry, no sync, no
backup. Deleting the directory deletes the engagement, and the next run
under that name starts from nothing.

`tokens.db` holds the values it has replaced, so that it can put them
back, and parts of the model's replies as it wrote them, with
placeholders. They are the same values already in your scan output, configs and
notes on this machine, and by default the file is kept in your home
folder. Handle the directory like the rest of the engagement: keep it on
an encrypted disk, and delete it when the engagement ends. It is separate
from your working folder, so deleting that folder does not remove it.

> [!WARNING]
> `debug.log` contains real values whenever debug logging is on. It is
> off by default.

Note that this directory defaults to `$HOME`, deliberately outside any
project working folder, so an agent session browsing its own working
directory can't stumble into it.

## The folder marker

Passing `--engagement` also drops a `.redactproxy-engagement` file in
the working directory. Later commands run from that folder read the name
from it, so you only type it once:

```bash
cd ~/engagements/eng-2026-014
redactproxy --engagement eng-2026-014   # first time
redactproxy                                  # every time after
redactproxy rules show                       # and for subcommands
```

Passing a different name overwrites the marker, and the folder's
commands use the new engagement's token store from then on. Nothing
asks first, so check the name before you pass it in a folder that
already has one. Commands that only show something (`rules show`,
`rules validate`, `tokens show`) leave the marker as it is, and a name
that does not exist is reported, not created. The proxy writes the marker only once it is
listening, so a start that fails (a refused `--listen`, a port in use)
leaves the folder on its old engagement. (The wizard asks only when you type an existing
engagement's name at its prompt.) There is no default
engagement name and no fallback: a command run in a folder with no
marker and no `--engagement` fails rather than guessing, because a
shared default is exactly how two clients end up in one token store.

## Crash safety

`tokens.db` survives an abrupt kill, not just a clean shutdown. A new
mapping is written and flushed to it before the placeholder is used in a
request, so the proxy can never be killed holding a token that isn't on
disk. Everything minted in earlier runs is still there when you restart;
only the request in flight is lost.

This is also why minting a large batch of new values is slower than
re-sending the same content: each value is its own committed write.

## One process per engagement

`tokens.db` is a bbolt file, an embedded key-value database, and bbolt
lets only one process hold `tokens.db` open at a time. Two
consequences:

- You cannot run two proxies for the same engagement. The second exits
  immediately with a lock error.
- `redactproxy tokens show` and `tokens remove` cannot run while the
  proxy is up for that engagement. Use the proxy's own console instead;
  see [Tokens and the live console](./tokens.md).

`rules.json` is not lock-held that way. It is a plain file, polled every
two seconds, so `rules` commands work fine from another terminal against
a running proxy.

## Running several engagements at once

Start one `redactproxy` per engagement, each on its own `--listen`
address, and point each agent session at the matching port:

```bash
# terminal 1
cd ~/engagements/eng-2026-014 && redactproxy --listen 127.0.0.1:8787

# terminal 2
cd ~/engagements/other-client && redactproxy --listen 127.0.0.1:8788
```

One process serves exactly one engagement. If you use a non-default port
in a folder the wizard configured, re-run the wizard with the matching
`--listen` so the settings files agree, or the folder's agent will keep
pointing at the old port.

One process can serve Claude Code and OpenCode in the same folder at
once: they share the engagement, so they see the same placeholders.

`--listen` must be a loopback address unless you opt out. `127.0.0.1`,
`::1` and `localhost` are accepted; anything else, including the bare
`:8787` shorthand that binds every interface, is refused at startup.

### Running the agent on another machine

When the agent runs somewhere else (a VM, a container, a jump box),
bind the proxy to an address that machine can reach and add
`--allow-non-loopback`:

```bash
redactproxy --listen 10.0.5.20:8787 --allow-non-loopback
```

Then point that machine's agent at it: for Claude Code,
`ANTHROPIC_BASE_URL=http://10.0.5.20:8787`; for OpenCode, the provider's
`baseURL` in `opencode.json`, with the same path the wizard would write.

If that machine reaches the proxy by DNS name rather than by IP address,
also list the name with `--allow-host`, for example
`--allow-host buildbox.lan`. Requests addressed to any other name are
refused.

The proxy warns at startup, and means it. It has no authentication, and
every response it returns is detokenized, so anyone who can reach the
port and has any API key of their own can ask the model to repeat
placeholder values and read the real ones back. Treat the port like the
token store itself:

- bind a specific interface rather than `0.0.0.0` where you can,
- firewall the port so only the machine running the agent can reach it,
- never use it on a shared or untrusted network,
- stop the proxy as soon as the session is over.

## Retiring an engagement

There is no "close engagement" command. When the work is done:

```bash
rm -rf ~/.redactproxy/engagements/eng-2026-014
```

That removes the mappings, the rules, and the debug log if there is one.
Also clean up the working folder's `.redactproxy-engagement`, the
placeholder note in `CLAUDE.md` or `AGENTS.md`, and
`.claude/settings.local.json` or `opencode.json` (which may hold your
provider key) if the folder itself is being kept for anything else.
Remember that the agent's own transcripts still hold the real values you
saw on screen.
