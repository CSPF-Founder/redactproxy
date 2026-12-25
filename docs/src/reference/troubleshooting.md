# Troubleshooting

Each heading below is a symptom. Find the one that matches what you are
seeing and work from there.

## `redactproxy: command not found`

`$GOPATH/bin` is not on your `PATH`. Either add it:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
```

That lasts for the current shell only; add the same line to your shell
profile (`~/.bashrc`, `~/.zshrc`) to keep it.

or build locally and use the path directly:

```bash
make build
./bin/redactproxy -h
```

## `no --engagement given, and no .redactproxy-engagement marker found`

You are in a folder that has never been set up. There is deliberately no
default engagement name, because a shared default is how two clients end
up in one token store.

```bash
redactproxy wizard --engagement eng-2026-014   # or
redactproxy --engagement eng-2026-014          # remembered from now on
```

## `invalid engagement name`

Names are 1 to 64 characters of letters, digits, underscore and hyphen.
No dots and no slashes, because the name becomes a directory name.

If a hand-edited `.redactproxy-engagement` file caused this, fix or
delete that file.

## `another redactproxy process is already running for this engagement`

Only one process can hold `tokens.db` open. Either a proxy is already up
for this engagement, or one exited without releasing the lock.

```bash
pgrep -af redactproxy
```

To run two engagements at once, give each its own `--listen` address.
See [Engagements and storage](../engagements.md#running-several-engagements-at-once).

## `tokens show` / `tokens remove` fails with a lock error

Same lock, and expected while the proxy is running. Type the command
into the proxy's own terminal instead:

```text
show
remove xyzcorp-fixture.internal
```

Stopping the proxy would drop whatever agent request is in flight.
See [Tokens and the live console](../tokens.md#the-live-console).

## `--listen is not a loopback address; refusing to bind`

By default only `127.0.0.1`, `::1` and `localhost` are accepted. The bare
`:8787` shorthand is refused on purpose: it genuinely binds every
interface, and this proxy handles sensitive data with no
authentication in front of it.

If the agent really does run on another machine, add
`--allow-non-loopback` and read the warning it prints first; see
[Running the agent on another machine](../engagements.md#running-the-agent-on-another-machine).

## The agent can't connect

The proxy isn't running, or runs on another address. Claude Code
reports a connection error and retries; OpenCode shows a request
error. Neither falls back to the provider directly while its settings
point at the proxy, so nothing leaks: start `redactproxy` in the
folder and try again.

## Claude Code isn't going through the proxy

The proxy prints no traffic and Claude Code behaves normally. Check, in
order:

1. Is the folder's settings file pointing at the right port?
   ```bash
   grep ANTHROPIC_BASE_URL .claude/settings.local.json
   ```
   It must match the address the proxy actually bound, including a
   non-default `--listen`.
2. Is `ANTHROPIC_BASE_URL` set in the shell to something else? In a
   folder with the settings file, the file's value is the one used. In
   a folder without it, a stale export from another engagement sends
   Claude Code to that engagement's proxy. `echo $ANTHROPIC_BASE_URL`.
3. Did you start `claude` from the same folder? The settings file is
   per-folder.

Re-running `redactproxy wizard --listen <addr>` in the folder fixes a
port mismatch.

## OpenCode isn't going through the proxy

Check, in order:

1. Is `opencode.json` in the folder you start `opencode` from, and does
   the provider's `baseURL` point at the proxy's address?
   ```bash
   grep baseURL opencode.json
   ```
2. Do `model` and `small_model` name that provider? A model from another
   provider goes straight to it. The proxy's startup check flags this.
3. Does `enabled_providers` list only that provider? Otherwise `/model`
   can pick another one.

Re-running `redactproxy wizard` in the folder fixes all three.

## OpenCode answers with an authentication error

With z.ai, the key is either in `opencode.json` or in OpenCode's own
store. If you left the wizard's key prompt blank, save it once:

```bash
opencode auth login
```

and pick "Z.AI Coding Plan" or "Z.AI", matching the kind of key the
wizard was told you have. A key saved under the other one is not used.

## The proxy warns that OpenCode can send data around it

```text
WARNING: this folder's OpenCode can send data around this proxy. Run
`redactproxy wizard` here to fix that, or set in opencode.json by hand:
  - "share": "disabled"
  ...
```

Something in `opencode.json` or `opencode.jsonc` lets requests skip the
proxy: sharing on, another provider enabled, or a model on another
provider. The warning lists each one. Re-run the wizard, or fix them by
hand from [Configuring OpenCode](../opencode.md).

## The proxy warns that OpenCode uses the Messages API

```text
WARNING: this folder's OpenCode uses the Anthropic Messages API (zai-coding-plan). Its
system prompt, with the working directory and the whole AGENTS.md, is not redacted;
a request with sensitive data in it is blocked.
To have it redacted, run `redactproxy wizard` here and choose Chat Completions.
```

Working as described. Re-run the wizard and choose Chat Completions, or
keep sensitive details out of `AGENTS.md` and the folder path. See
[Coverage and limits](../security/gaps.md#the-messages-api-system-prompt).

## `could not read this folder's OpenCode config`

`opencode.json` or `opencode.jsonc` is not valid, even allowing for the
comments and trailing commas OpenCode accepts. The proxy skips its
OpenCode checks until the file is fixed. OpenCode would most likely
refuse it too.

## The proxy warns that this folder isn't hardened

```text
WARNING: this folder's Claude Code isn't fully hardened against channels that
bypass this proxy entirely...
```

Settings the wizard normally writes are missing, usually because you set
`ANTHROPIC_BASE_URL` by hand or copied an older settings file. The
warning lists exactly what is absent. Run `redactproxy wizard` in the
folder to fix it, or add them by hand from
[Configuring Claude Code](../claude-code.md).

## The proxy warns that my folder name will leak

```text
level=WARN msg="current directory matches a block-list pattern and WILL be sent
to the upstream API unredacted..."
```

With OpenCode on the Messages API the message says instead that requests
from the folder are refused, or sent with the path in them if the proxy
runs with `--allow-unscanned-system`.

Your working directory is named after the client, and the agent puts it
into its system prompt, which the proxy does not rewrite. The warning
names the agent. See
[Your folder name](../security/gaps.md#your-folder-name).

A folder set up only for OpenCode on Chat Completions gets an `INFO`
note instead: its path is scanned, so the rule you added redacts it.

Rename the folder to an engagement code and work from there.

## The model keeps "correcting" the placeholder values

The placeholder note is missing, so the session has no idea what those
strings are.

```bash
redactproxy memory --write ./CLAUDE.md   # Claude Code
redactproxy memory --write ./AGENTS.md   # OpenCode
```

Then start a fresh session. See
[the CLAUDE.md note](../claude-code.md#the-claudemd-note).

## A real value reached the model unredacted

First establish which kind of gap it is:

- **No detectable shape** (a client name, a codename, a project name):
  expected. Add it with `rules block`.
- **Encoded** as hex, an `xxd` dump, compressed data, or base64 inside
  base64: expected. Decode locally first. Base64 itself is checked; see
  [Encoded data](../security/gaps.md#encoded-data) for the pieces that
  are not.
- **A bare apex domain on a `.do`/`.ai`/`.rs`/`.sh` TLD**: expected.
  Use `rules block --domain`.
- **Your folder name**: see above.
- **OpenCode on the Messages API**, and the value was in `AGENTS.md` or
  the folder path: expected; see
  [Coverage and limits](../security/gaps.md#the-messages-api-system-prompt).
- **Inside a PDF or an image you allowed**: expected. See
  [Attachments, images, video and audio](../rules.md#attachments-images-video-and-audio).
- **Anything else**: this is a bug. Open an
  [issue](https://github.com/CSPF-Founder/redactproxy/issues), and
  describe the shape of the value rather than the value itself.

Then, regardless: a value that already reached the model stays in that
conversation, and can be restated permanently in a `thinking` block that
cannot be rewritten. **Start a new conversation.**

## Something innocent is being redacted

Over-redaction. The proxy inspects text with no notion of code
structure, so something merely domain-shaped (`config.live`) can get
tokenized.

Commands still work, because the real value is put back. The model may
misread a hidden version number; fix it with `rules allow`:

```bash
redactproxy rules allow "config.live"       # stop redacting it
redactproxy tokens remove "config.live"     # drop the mapping already minted
```

## A rule I added isn't doing anything

Three usual causes:

1. **Requests already sent cannot be changed.** The new rule hides the
   value in every later request, earlier turns included, but the model may
   already have seen it. Start a fresh conversation.
2. **An allow entry is shadowing it.** An allow entry always overrides a
   block entry for the same value. `rules show` flags the pair.
3. **The file didn't reload.** Check the proxy's output for
   `rules.json could not be read again; the previous rules stay active`
   or `rules.json reload failed; keeping previous rules active`, then run
   `redactproxy rules validate`.

## `the token store is damaged`

`tokens.db` was cut off or overwritten, by a full disk or a broken copy.
The proxy does not start, and leaves the file as it is. Put a copy from a
backup in its place. Without one, the placeholders made so far cannot be
turned back into values: move the file away yourself, and start a new
conversation.

## `rules.json is invalid` on startup

The proxy refuses to start on a broken ruleset rather than running with
less protection than you configured.

```bash
redactproxy rules validate
```

It names the bad entry. A common cause is an invalid regex; remember
that a backslash in a JSON string is written `\\`.

## A category I disabled came back, or one I added disappeared

Category names are reconciled against the running build every time the
file is written, and names it does not recognize are dropped with a note
on stderr. Case matters: `Cloud.AWS` is not `cloud.aws`.

Run `redactproxy rules show` for the exact current names.

## Disabling an `allowlist.*` category made things worse

Working as intended, and the reason those five carry a warning.
Disabling an allowlist category makes **more** get redacted, not less,
so the model starts seeing tokens where it used to recognize GitHub or a
CDN host. Re-enable it:

```bash
redactproxy rules enable allowlist.wellknown_platforms
```

See [The allowlist categories](./categories.md#the-allowlist-categories).

## The first big scan is slow

Expected. A body that mints hundreds of new values at once, a
full-subnet `nmap` being the obvious case, pays one committed write per
value, which is what makes the store crash-safe. Sending the same output
again costs nothing, because scan results are cached by content hash.

## `blocked by the local proxy` (400 or 415)

The proxy refused the request and told the agent why. The message says
which case it is:

- **`this engagement does not allow images`** (or file attachments,
  video, audio): the request carried media, which is blocked by default.
  Remove it, or allow it with the command the message names, such as
  `redactproxy rules images allow`. The attachment stays in the
  conversation and is resent with every request, so start a new
  conversation (or rewind to before it) rather than retrying.
- **`the link holds sensitive data`**: media is allowed, but the request
  gives a link to it instead of the file, and the link names something
  the proxy would redact. Download the file and attach it, or
  `redactproxy rules allow` the host if it is not sensitive data. As above,
  the link stays in the conversation.
- **`... is not an API it can redact`**, or **`the OpenAI Responses API
  is not supported`**: the agent sent a body to a path the proxy has no
  walker for. Point it at Chat Completions or the Messages API. See
  [Providers and API formats](../providers.md).
- **`has an unrecognized field`** or **`unrecognized type`**: a Chat
  Completions field or Messages content block the proxy does not know,
  usually from a newer agent or provider feature. Turning the feature
  off in the agent usually helps; otherwise open an issue naming the
  field (not its value).
- **`the request body is not JSON`** (415): a form upload or other
  non-JSON body, which cannot be redacted.
- **`request body is not valid JSON`** (400): the body is labelled or
  shaped as JSON but does not parse, so it cannot be scanned.

### `the system prompt holds sensitive data`

The agent uses the Messages API and put something the proxy would redact
into its system prompt, which the proxy never changes. The proxy's
console lists what it found. For OpenCode it comes from `AGENTS.md` or
the folder path:

- take it out of `AGENTS.md`, or work in a folder with a neutral name;
- if it is a false match, `redactproxy rules allow` it;
- with z.ai, switch to Chat Completions, where the system prompt is
  redacted like any message;
- or start the proxy with `--allow-unscanned-system` to send it as it is.

## A `400` that names `mcp_tool_use`

The conversation has tool calls made under another provider, and the new
one does not take them. Start a new conversation with `/clear`.

## A request failed instead of going through

By design. Anything on the request path that cannot finish redacting
returns an error rather than forwarding bytes. An unredacted forward is
the one outcome this project treats as worse than a broken request.

Check the proxy's output for the specific reason. A body over
`--max-body-mb` (64 MiB by default) is a common one. Another is
`it has used every placeholder for IPv4 networks` (a `502`): the
engagement has seen more than 512 distinct /24 networks, typically from
a wide scan. Restart the proxy with `--extended-ipv4-pool`.

A `503` with `proxy at capacity, retry shortly` means more requests
than `--max-concurrent` (16 by default) were waiting for the provider at
once, and none finished within 30 seconds. Agents usually retry it on their own; raise the flag if it keeps
happening.

## Errors after a VPN, Wi-Fi or network change

Changing networks kills the proxy's open connection to the provider
without closing it. The proxy checks the connection with HTTP/2 pings
and notices within about 30 seconds, logging
`http2: client connection lost`. What happens next depends on how far
the request had got:

- **No answer yet.** The proxy sends the request again on a new
  connection, up to twice, 1 and 3 seconds apart, and logs
  `connection to the provider failed before it answered (network
  change?); trying again`. The agent just sees a slower answer. If the
  provider had already started on the lost request, that work is paid
  for twice.
- **Mid-reply.** A reply that has started cannot be resumed. The proxy
  logs `the provider's stream broke off before it finished`, tells the
  agent the reply failed, and breaks its connection, as the provider
  would if the agent talked to it directly. Claude Code and OpenCode
  then retry on their own.

There is no need to restart the proxy. If the agent still shows an
error, send the message again.

## `403` with `refused by the local proxy`

The request's `Host` header was a DNS name the proxy wasn't told about,
or the request came from a web page. Point the agent at the proxy by
IP address or `localhost`, or start the proxy with
`--allow-host <name>` for the name you use. See the
[CLI reference](./cli.md).

## `--upstream must be an absolute URL` / `must use http or https`

Caught at startup rather than surfacing later as a generic provider
failure. Check `upstream.txt` for the engagement, or the `--upstream`
value you passed.

## `the upstream in ... is still the wizard's placeholder`

The wizard wrote a manual-provider skeleton and `upstream.txt` still
holds `https://REPLACE-ME.example.com`. Put your provider's base URL in
the file the message names, or run `redactproxy wizard` again. See
[Providers and API formats](../providers.md).

## Increasing verbosity

```bash
redactproxy --debug-level new
```

> [!WARNING]
> Every level above `off` writes real values to `debug.log` in
> plaintext. Read
> [Debug logging](../security/debug-logging.md) before turning it on,
> and delete the file afterwards.

Try `redactproxy tokens show` first. It lists every value that was
replaced, without writing anything new to disk. Hosts, email addresses
and URLs are listed under their domain, so look for the domain, not the
whole host. A value whose domain or own entry is missing was not
recognized, and went out as it is.

## Reporting a bug

Include `redactproxy version`. Bug reports, including suspected
redaction leaks, go to the [issue
tracker](https://github.com/CSPF-Founder/redactproxy/issues), and should
not themselves contain sensitive data.
[SECURITY.md](https://github.com/CSPF-Founder/redactproxy/blob/main/SECURITY.md)
lists what to report privately instead.
