# rules.json

One per engagement, at
`$HOME/.redactproxy/engagements/<name>/rules.json`. It holds which
detector categories are enabled, any custom block and allow entries, and
the media settings.

Hand-editing is supported and the file is written to be
self-documenting: every known category appears in it with its
description and, where relevant, its warning. Run
`redactproxy rules validate` afterwards.

## Shape

```json
{
  "categories": {
    "cloud.aws": {
      "enabled": true,
      "description": "AWS access key IDs (AKIA/ASIA-prefixed) and secret access keys ..."
    },
    "allowlist.wellknown_platforms": {
      "enabled": true,
      "description": "Exempts well-known public dev platforms (github.com, ...)",
      "warning": "Disabling this makes MORE get redacted, not less: ..."
    }
  },
  "block": [
    {
      "value": "XYZCorp",
      "regex": false,
      "note": "wizard 2026-09-05, customer name",
      "label": "client"
    },
    {
      "value": "xyzcorp-fixture.internal",
      "regex": false,
      "note": "wizard 2026-09-05, domain",
      "is_domain": true
    }
  ],
  "allow": [
    {
      "value": "mylab.internal",
      "regex": false,
      "note": "our own lab"
    }
  ],
  "attachments": "block",
  "images": "block",
  "video": "block",
  "audio": "block"
}
```

## `categories`

A map of category name to state.

| Field | Type | Meaning |
|---|---|---|
| `enabled` | bool | whether the detector runs |
| `description` | string | maintained by redactproxy; edits are overwritten |
| `warning` | string | present on the inverted `allowlist.*` categories |

The map is reconciled against the running build every time redactproxy
writes the file: missing categories are added with their defaults, and
names the build does not recognize are dropped, with a note on stderr:

```text
note: rules.json had a category "Cloud.AWS" this build doesn't recognize, so it
was dropped. If it was meant to match an existing category, check for a typo
(case matters) ...
```

Case matters. That note exists because a silently-reverted typo on a
file whose whole premise is "safe to hand-edit" is exactly the trap
worth flagging.

A setting the build does not know elsewhere in the file, such as
`"regexp"` for `"regex"`, is an error instead: the file is refused, and a
running proxy keeps the rules it has.

`rules validate` warns about unrecognized names without writing
anything, which makes it the safe way to check an edit before it takes
effect.

## `block` and `allow`

Arrays of entries.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `value` | string | required | the literal string or regex |
| `regex` | bool | `false` | treat `value` as a regular expression |
| `note` | string | omitted | free text explaining why the entry exists |
| `label` | string | omitted | block entries only; 2 to 20 letters that say what the value is. The placeholder shows them, so they are sent to the provider |
| `is_domain` | bool | omitted | block entries only; give the value structure-preserving domain treatment |

**Block** entries match case-insensitively as a substring. A `regex`
entry is used as written, so it is case-sensitive unless it starts with
`(?i)`.
**Allow** literal entries match the exact value only, case-insensitively. An
entry for a domain also covers the hosts under it; an entry for a host
covers only that host. A `regex` allow entry is matched against what a
detector found (a domain without its host part, a whole email address,
an IP), never a whole host. It is used as written, unanchored and
case-sensitive, so anchor it at both ends (`^mylab\.internal$`): `dev`
would exempt anything containing `dev`. `is_domain` has no effect on an
allow entry.
See [Allowing a value](../rules.md#allowing-a-value).

An allow entry always overrides a block entry for the same value, with
no exception. The CLI refuses to create such a pair; `rules show` flags
one left over from a hand edit:

```text
Block:
  - [string] "mylab.internal"  ⚠ has NO effect: an Allow entry for the same value always overrides Block
```

### `is_domain`

```json
{"value": "xyzcorp-fixture.internal", "regex": false, "is_domain": true}
```

Equivalent to `rules block --domain`. The value is treated as a real
domain and tokenized with structure preserved, everywhere it appears:
bare, as a subdomain, inside an email address, or in a URL. Without it,
the entry is opaque text matched literally.

Give the **base** domain, no `www.` and no subdomain.

A hand-edited file gets no interactive warning, so a nonsensical
`is_domain` (set on a URL by accident, say) is handled quietly rather
than breaking anything: it falls back to an ordinary literal block
value, and redactproxy logs a one-time warning at startup or reload:

```text
level=WARN msg="block entry marked \"is_domain\" doesn't look like a real
domain; treating it as an ordinary literal block value instead" value=...
```

### Regex entries

```json
{"value": "10\\.42\\.\\d+\\.\\d+", "regex": true, "note": "customer VPN range"}
```

Go's `regexp` syntax (RE2). Remember JSON string escaping: a regex
backslash is written `\\`.

An invalid pattern fails `rules validate`, and on a live reload the
proxy logs the error and **keeps the previous rules active** rather than
starting to send unredacted traffic.

## `attachments`, `images`, `video` and `audio`

Strings, each `"block"` or `"allow"`. They say whether a request
carrying that kind of media is refused, since the proxy cannot redact
inside it:

| Field | Covers |
|---|---|
| `attachments` | PDFs and other attached files |
| `images` | screenshots and pictures |
| `video` | Chat Completions `video_url` parts |
| `audio` | Chat Completions `input_audio` parts |

**Missing or empty means block**, so an engagement that never chose is
protected. Any other value fails `rules validate`. Set them with
`redactproxy rules attachments|images|video|audio allow|block`, or let
the wizard ask. See
[Attachments, images, video and audio](../rules.md#attachments-images-video-and-audio).

## Concurrency

Every command that modifies the file does the whole load-modify-save
cycle under a lock, so two concurrent `rules` commands cannot silently
discard each other's change. A running proxy takes the same lock when it
reconciles categories at startup.

`rules.json` is not held open the way `tokens.db` is. It is polled every
two seconds, so edits from any source reach a running proxy within a
couple of seconds with no restart.

## What is not in this file

- **Minted mappings** live in `tokens.db`. See [Tokens](../tokens.md).
- **The upstream provider** lives in `upstream.txt`, one bare URL and
  never a credential. See [Providers and API formats](../providers.md).
- **Agent settings** live in the working folder: Claude Code's in
  `.claude/settings.local.json`, OpenCode's in `opencode.json`. See
  [Configuring Claude Code](../claude-code.md) and
  [Configuring OpenCode](../opencode.md).
