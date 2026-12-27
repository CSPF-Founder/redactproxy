# Rules: what to redact

Rules are per-engagement and live in that engagement's `rules.json`.
There are two separate kinds of thing you can name, and they are always
separate commands, never guessed from the argument:

- A **category** is a built-in detector (`cloud.aws`, `network.mac`) or
  a built-in exception (`allowlist.wellknown_platforms`). You
  `enable` or `disable` it.
- A **value** is a literal string or regex you add yourself. You
  `block` or `allow` it.

The commands warn when a value you block happens to match a category
name.

## Changes apply live

`rules.json` is polled every two seconds, so a change from the CLI, the
wizard, the proxy console, or a hand edit reaches a running proxy within
a couple of seconds. No restart, and no dropped in-flight request.

> [!IMPORTANT]
> Rule changes apply to everything sent from then on, including the
> earlier turns the agent resends with every request. A new block rule
> scrubs the value from later requests but cannot recall the ones that
> already carried it; start a fresh conversation if that matters.
> Disabling a category or adding an allow entry **un-redacts** earlier
> turns on the next request, so make those changes before a
> conversation starts. See
> [Where rules do and don't reach back](./security/gaps.md#where-rules-do-and-dont-reach-back).

If a reload finds `rules.json` invalid, or the file has been removed,
the proxy logs the error and keeps the previous rules active rather
than starting to send unredacted traffic. A removed file applies again
as soon as it is back; to run with no rules at all, restart the proxy.

## Blocking a value

```bash
redactproxy rules block "XYZCorp"
```

A block entry matches **case-insensitively as a substring**, so
`XYZCorp` also catches `XYZCorporation`. The space in a multi-word
entry matches any spacing, so `Acme Corp` also catches `Acme  Corp`, a
line wrapped between the two words, `Acme_Corp` and `Acme-Corp`, and the
forms a space takes in a URL (`Acme+Corp`, `Acme%20Corp`), in HTML
(`Acme&nbsp;Corp`, `<b>Acme</b> <b>Corp</b>`) and in coloured terminal
output. Zero-width characters and soft hyphens inside a name, which text
copied from web pages can carry, don't stop a match either. A space does
not match nothing, though: add the joined form a multi-word name takes
in file names, bucket names and accounts as an entry of its own, such as
`AcmeCorp` next to `Acme Corp`. The wizard offers it, and `rules block`
prints the command. This is what you
use for everything with no detectable shape: company names, trading
names, product names, internal codenames, project names.

Add a note so the entry is still legible months later:

```bash
redactproxy rules block --note "acquired subsidiary" "XYZAnotherCorp"
```

Or use a regex:

```bash
redactproxy rules block --regex --note "office VPN range" '10\.42\.\d+\.\d+'
```

A regex is used exactly as written, so it is **case-sensitive** unless
you start it with `(?i)`: `'(?i)project\s+falcon\d+'`.

### Adding a label

Tell the model what a value is with `--label`, a word of 2 to 20 letters:

```bash
redactproxy rules block --label name "Maria Quill"
redactproxy rules block --label address "12 Harbor Lane"
```

The model then sees `tok-blocked-name-<hex>` and
`tok-blocked-address-<hex>`, so it knows which one is a person. The label is
sent to the provider; a note is not. The names you type in the wizard get
the label `company`.

The same command adds or changes the label of a value that is in the list
already. A value that has a placeholder keeps it, and the command prints the
`tokens remove` line that gives it a new one with the label.

### Blocking a domain

By default `rules block` treats its value as opaque text: matched and
redacted, nothing about it preserved. Add `--domain` when the value
really is a domain, and it gets the same structure-preserving treatment
as any domain the tool finds on its own, everywhere that domain turns
up, whether as a subdomain, inside an email address, or in a URL:

```bash
redactproxy rules block --domain "xyzcorp-fixture.internal"
```

The wizard's "Domains" prompt does this for you, so anything entered
there already counts as a domain entry.

Always give the **base** domain: no `www.`, no subdomain. Subdomains,
emails and URLs resolve from the base automatically; it does not work in
the other direction. Entering a subdomain by mistake still works, since
it resolves back to the base, but the CLI points it out.

Internal-only names work too: an Active Directory forest, a private
naming scheme, anything that will never appear on a public suffix list.
`--domain` takes your word for it and only checks that the value is
syntactically a hostname. A URL, an email address or an arbitrary string
still gets added, but as an ordinary literal value, with a warning
explaining why.

This flag exists partly because of a deliberate detection gap: bare
apex domains on file-extension TLDs (`.do`, `.ai`, `.rs`, `.sh`, `.py`
and friends) are not detected automatically, because `main.rs` and
`logo.ai` are far more often filenames. Use `--domain` for those.

## Allowing a value

```bash
redactproxy rules allow "mylab.internal"
```

A literal allow entry matches the **exact** value only, case-insensitively.
That is deliberately narrower than `block`: an allow entry takes
protection away, so it should be as specific as possible.

Domains are the one widening. An entry for a domain covers it and every
host under it: `mylab.internal` also leaves `box.mylab.internal` and
`ops@mylab.internal` alone. An entry for a host, such as
`box.mylab.internal`, covers only that host and email addresses at it,
so `db.mylab.internal` is still redacted. `--domain` is for block
entries only.

An address, `10.20.4.10`, allows that address only. A network,
`10.20.4.0/24` or `10.20.4`, allows every address in it. A phone number
is matched however it is written. None of them lets through a password in
a link to that address.

An allow entry does not undo a block entry it merely contains. With
`XYZCorp` blocked, allowing `XYZCorp-lab` still leaves `XYZCorp`
redacted inside it, because the block entry matches the substring. To
keep `XYZCorp-lab`, make the block entry narrower.

For a host with an address in its name, such as
`10-20-30-40.mylab.internal`, the domain and the address are decided
separately: allowing `mylab.internal` still replaces the address, and
allowing the network `10.20.30` still replaces the domain. Allow that
exact host to keep all of it.

Allowing a host shows its domain. With `box.mylab.internal` allowed,
the model can work out that the placeholder in `db.<placeholder>.internal`
stands for `mylab`. Use host entries for your own infrastructure, not
for a client's.

A `--regex` allow entry is matched against what the detector found,
not the whole host: the domain (`mylab.internal`, without the host
part), a whole email address, an IP address, a secret. So
`--regex '^mylab\.'` covers every host under `mylab.internal`, and a
pattern written for a host name such as `^dev` does not exempt
`dev.client.com`. To allow one host, use a literal entry.

A regex is used as written: unanchored and case-sensitive. `--regex dev`
exempts every domain, email address and secret that contains `dev`,
such as `devcorp.com`, `dev@client.com` or a token with `dev` in it.
Anchor the pattern at both ends: `'^mylab\.internal$'`.

Use it for your own infrastructure, your own testing tooling, and for
false positives you want to stop seeing.

> [!WARNING]
> An allow entry always overrides a block entry for the same value, with
> no exception. Because a value in both lists would never mean anything,
> `block` and `allow` refuse to add a value already covered by the other
> list, and `rules show` flags any existing contradictory pair left over
> from a hand edit.

## Removing an entry

```bash
redactproxy rules remove "XYZCorp"
```

Removes the value from the block list, the allow list, or both,
whichever it is in. It says which.

This changes what gets redacted in future. It does not delete a mapping
already minted; for that see [Tokens](./tokens.md).

## Turning detectors on and off

```bash
redactproxy rules disable india_pii.pan
redactproxy rules enable india_pii.pan
```

Naming a bare category toggles every subcategory under it in one call:

```bash
redactproxy rules disable india_pii     # both aadhaar and pan
```

`rules show` lists every category with its current state and
description. The full list is in
[Detector categories](./reference/categories.md).

Disabling a detector is a real reduction in protection, so the proxy
logs a warning line for it at startup and on every reload, rather than
letting it scroll by as routine output.

Some values keep being redacted after a disable:

- **Another detector catches them.** A few shapes match more than one
  category: a GPP `cpassword` and a machine account's hash are also
  caught by the password detectors, and much of a connection string by
  the domain and email detectors. A Google API key is also caught as a
  bearer token, but only after `Authorization: Bearer`; anywhere else it
  goes through once `cloud.google_api_key` is off.
- **Secrets already replaced.** Passwords, bearer tokens, connection
  strings and other secrets found only by the label beside them are
  recognized by value once the proxy has replaced them, because the
  agent repeats them later without the label. Turning their category
  off stops new ones being found; the ones already replaced stay
  redacted until you `tokens remove` them.
- **The name in an email.** With `contact.email` off, an address is
  left alone only if its domain is not redacted either. At a redacted
  domain the part before the `@` is still replaced, because it names a
  person at the client.

### The allowlist categories are inverted

Five categories work backwards from the rest:

| Category | Exempts |
|---|---|
| `allowlist.wellknown_platforms` | github.com, npmjs.com, stackoverflow.com and similar |
| `allowlist.web_infrastructure` | CDN, font, analytics and widget hosts |
| `allowlist.security_testing_services` | Burp Collaborator, interact.sh, webhook.site and similar |
| `allowlist.third_party_saas` | specific vendor products a client integrates with |
| `allowlist.version_numbers` | four-part version numbers that look like addresses (`Oracle version 11.2.0.4`) |

These exist so the model can recognize infrastructure that carries no
client identity. It is useful for the model to know that a domain is
GitHub, or that a callback host is Burp Collaborator and therefore your
own tooling rather than the client's.

**Disabling one of these makes more get redacted, not less.** `rules
show` flags them with a warning for exactly that reason. Most
engagements should leave all five enabled.

`allowlist.third_party_saas` keeps vendor domains readable. They show part
of the client's tech stack, not who the client is. Disable this category
to hide them too.

## Attachments, images, video and audio

Some content the proxy cannot read, so it cannot redact it: a PDF or
other attached file, an image, a video, a recording. Each has its own
setting, and each **blocks by default**: a request carrying one is
refused, with a message saying how to allow it.

```bash
redactproxy rules attachments allow   # PDFs and other files
redactproxy rules images allow        # screenshots and pictures
redactproxy rules video allow         # Chat Completions video parts
redactproxy rules audio allow         # Chat Completions audio parts
redactproxy rules images block        # and back
```

Text around and inside them is redacted either way: a document's title,
a file name, a plain-text document. Video and audio exist only in the
Chat Completions API; Claude Code cannot send them.

The agent sees the refusal as an API error:

```text
blocked by the local proxy: this engagement does not allow images, because what
they show cannot be redacted. Remove the image, or allow them with
`redactproxy rules images allow`
```

The agent resends the whole conversation with every request, so once
an image (or a file, video or recording) is in it, every later request
carries it again and is refused too. Start a new conversation, or rewind
to before the attachment if the agent can.

Allowing one does not cover a link to it. If the request gives an
address for the provider to download the image or file from, and the
address holds something the proxy would redact, the request is refused:
a redacted link would not load. Download the file and attach it instead,
or `rules allow` the host if it is not sensitive data.

Allow one only for an engagement where it can't carry sensitive data, or
for a short task, and block it again afterwards. To have the agent read
a client PDF, extract the text locally (`pdftotext report.pdf
report.txt`) and point it at the text file, which is redacted like
anything else.

`rules show` lists the four settings, and the wizard asks about them.
Like every rule change they reach a running proxy within a couple of
seconds.

## Base64

Text of 24 or more base64 characters is decoded and checked like any
other text, with your block and allow entries. If it holds sensitive
data, the whole piece becomes one placeholder, and the original comes back byte
for byte. The category is `encoded.base64`, and it is on by default, also
for engagements set up with an older version:

```bash
redactproxy rules disable encoded.base64
redactproxy rules enable encoded.base64
```

With it off, sensitive data inside base64 is sent to the provider as it
is.
Placeholders made while it was on are still swapped back, and other
detectors keep working, such as those for JWTs, private keys, and a
password found by its label. The wizard asks about it after the media
questions. What it does not cover is listed under
[Encoded data](./security/gaps.md#encoded-data).

## Disabling a category for one run

```bash
redactproxy --disable cloud.aws,network.mac
```

This merges with `rules.json`'s own disabled list rather than replacing
it, and is not persisted. An unknown name stops the proxy at startup,
as it does for `rules disable`. It stays in effect for the life of that
process, including across rule reloads. For a change that outlives the
run, use `rules disable`.

## Reviewing what's active

```bash
redactproxy rules show        # categories, block and allow lists, media settings
redactproxy rules validate    # check rules.json without starting the proxy
```

`rules validate` is the one to run after hand-editing the file. It
reports invalid entries, and warns about category names it does not
recognize, which are usually a case typo.

## Editing rules.json by hand

Supported, and the file is written to be self-documenting: every known
category appears in it with its description and, where relevant, its
warning. See [rules.json](./reference/rules-json.md) for the format, and
run `rules validate` afterwards.
