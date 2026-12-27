# Placeholder shapes

Every placeholder is built to stay clear of real values. Where the
structure of a value carries useful context, that structure is kept.

This is the same material `redactproxy memory` puts into an engagement's
`CLAUDE.md` or `AGENTS.md`, in more detail and written for you rather
than for the model.
If you are wondering whether a strange-looking string in a session is a
placeholder, this is the page.

## Structure-preserving shapes

These keep part of the real value, because that part is useful to reason
with.

| Value | Placeholder | What survives |
|---|---|---|
| Domain | `tok<16 hex>.<real suffix>` | the real public suffix, and any subdomain |
| Email | `user-<12 hex>@<domain token>` | the shape, and which org the domain belongs to |
| IPv4 | `198.18.<n>.<real host octet>`, then `198.19.<n>.…`; `240.<a>.<b>.…` with `--extended-ipv4-pool` | the host octet, so hosts stay distinguishable |
| IPv6 | `fd00:c0de:<32 bits>:<ending>` | a short ending such as `::15`. A longer one becomes `c0de:<48 bits>`, the same for that device on every network; one made from a MAC address gets the ending of that address's placeholder |
| Gmail, Outlook and similar | `user-<12 hex>@gmail.com` | the provider |
| Login in a link | `mysql://bob:FAKE-PASSWORD-<hex>@<host placeholder>` | the user name and the port |
| Windows login | `addomain-<12 hex>\account-<12 hex>` | that two logins share a domain; names such as `Administrator` stay |
| US or Canadian phone | `<area code>-555-01<2 digits>` | that it is such a number |
| International phone | `+91 55512 34567` | the real country calling code, the number of digits and the separators |

A worked example:

```text
mail.xyzcorp-fixture.internal  ->  mail.tok5198ede8bdbb1ada.internal
rahul.menon@xyzcorp-...        ->  user-428791a054d2@tok5198ede8bdbb1ada.internal
10.42.7.19                     ->  198.18.0.19
```

An address written into a host name is replaced inside it, in the same
form: `ip-10-42-7-19.ec2.internal` becomes `ip-198-18-0-19.tok….internal`,
and `grafana.10.42.7.19.nip.io` becomes `grafana.198.18.0.19.tok….io`.

A subdomain that repeats the organization's name would give the name
away, so such a host gets one token for the whole name instead:
`target-admin.target-corp.com` becomes `tok….com`. That token is not
the one `www.target-corp.com` gets, so the model cannot tell the two
hosts belong to the same organization.

Names and addresses written with escaped dots, as in a `grep` or `sed`
pattern or a JSON string, are replaced the same way with the escapes
kept: `portal\.xyzcorp-fixture\.com` becomes `portal\.tok…\.com`. A /24
written as a wildcard keeps its `.*` and shares the network's
placeholder: with `10.42.7.19` already `198.18.0.19`, `10.42.7.*`
becomes `198.18.0.*`. A short `10.42.7/24` and a URL-encoded
`10%2E42%2E7%2E19` share it too. A range over many networks,
`10.1.0-255.1-254`, gets one placeholder of its own. Defanged names keep their brackets:
`portal[.]xyzcorp-fixture[.]com` becomes `portal[.]tok…[.]com`.

In an LDAP name only the organization's label is replaced:
`DC=corp,DC=xyzcorp,DC=com` becomes `DC=corp,DC=tok…,DC=com`, with the
same placeholder `xyzcorp.com` has.

The subdomain, the shared org token across hostname and email, and the
host octet all survive. That is what lets the model reason about
relationships between hosts without ever seeing whose they are.

### Why these ranges

- **`198.18.0.0/15`** is RFC 2544 benchmarking space, reserved for
  network interconnect device testing and never publicly routed. It is
  used deliberately *instead* of an RFC 1918 range, because internal
  engagements routinely target real `10.x`, `172.16-31.x` and
  `192.168.x` addresses, and the token space must not overlap real
  targets. The first 256 networks of an engagement use `198.18.x`, the
  next 256 use `198.19.x`.
- **`240.0.0.0/4`** is the reserved "class E" block, which is never
  routed and not assigned to hosts. It is used only if you start the
  proxy with `--extended-ipv4-pool`, and then only once both halves of
  `198.18.0.0/15` are full. Placeholders there are written
  `240.<a>.<b>.<host>`. The RFC 5737 documentation ranges (TEST-NET) are
  never used for placeholders.

  An address already inside `198.18.0.0/15` or `240.0.0.0/8` (the part
  of class E placeholders use, since they always start with `240.`) is
  never redacted, because it cannot be told apart from a placeholder.
  That is harmless: real targets do not use either range.
- **`fd00::/8`** is RFC 4193 Unique Local Address space, never a real
  global address.
- **`555-01XX`** is the NANP exchange reserved for fictional use under
  every area code, the same convention film and TV rely on. With all
  ordinary area codes there are more than 78,000 of them.

> [!IMPORTANT]
> A placeholder IP is **not test data**. The range is reserved because
> that is what makes it unmistakable, not because the address behind it
> is any less real or less sensitive. A finding on `198.18.7.19` is a
> finding on a real external target.
>
> The shape invites the opposite inference, which is why the
> `redactproxy memory` note tells the model explicitly not to discount or
> deprioritize one. A report that reaches you with placeholders still in
> it describes real targets, not lab hosts.

## Credential shapes

These keep the vendor prefix, so the **type** of credential stays
recognizable, and replace everything after it. Knowing you found an AWS
key is useful; knowing which one is not.

| Value | Placeholder prefix |
|---|---|
| AWS access key ID | `AKIAFAKE` |
| AWS secret access key | `tok-aws-secret-` |
| GitHub token | `ghp_FAKE` |
| GitLab token | `glpat-FAKE` |
| Bitbucket | `ATBBFAKE` |
| Slack token | `xoxb-9999999999-9999999999-FAKE` |
| Slack webhook | `REDACTED-WEBHOOK-` |
| Stripe | `sk_live_FAKE` |
| Razorpay | `rzp_live_FAKE` |
| Google API key | `AIzaSyFAKE` |
| npm | `npm_FAKE` |
| DigitalOcean | `dop_v1_FAKE` |
| Cloudflare | `cfat_FAKE` |
| Azure storage key | `REDACTED-AZUREKEY-` |
| Artifactory | `AKCpFAKE` |
| Docker Hub | `dckr_pat_FAKE` |
| CircleCI | `CCIPAT_FAKE` |
| Terraform | `FAKE00000000.atlasv1.FAKE` |
| Snyk | `deadfake-dead-fake-snyk-` |
| Vault | `hvs.FAKE` |
| Twilio SID | `ACFAKE` |
| SendGrid | `SG.FAKE` |
| OpenAI | `sk-FAKE` |
| Anthropic | `sk-ant-api03-FAKE` |
| JWT | `eyJredacted...` |
| Session cookie or session key | `tok-session-` |
| CSRF token | `tok-csrf-` |
| AWS session token | `tok-aws-session-` |
| Google OAuth, Hugging Face, Shopify, PyPI, Databricks, Slack app, Telegram, Discord | `tok-google-oauth-`, `tok-huggingface-` and so on |
| Microsoft Entra client secret, Azure SAS signature | `tok-entra-`, `tok-azure-sas-` |
| Other bearer or API token | `tok-bearer-` |
| PEM private key | `-----BEGIN REDACTED PRIVATE KEY-----` |

A key with another prefix of the same vendor keeps that one, because it says
what the key can do: `sk_test_FAKE` for a Stripe test key, `rk_live_FAKE` for
a restricted one, `ASIAFAKE` for a temporary AWS key, `xoxp-…FAKE` for a Slack
user token, `gho_FAKE` or `github_pat_FAKE` on GitHub, `sk-ant-admin01-FAKE`
for an Anthropic admin key.

`FAKE` is the anchor: `K` is not a valid hex digit, so `FAKE` can never
appear inside a real random-hex secret. AWS
in particular never allocates `FAKE` as the four characters after
`AKIA`, so the placeholder is structurally non-issuable rather than just
visually distinct.

## Other shapes

| Value | Placeholder | Why it cannot be real |
|---|---|---|
| MAC address | `02:00:00:xx:xx:xx`, with the separators the address was written with | `02` sets IEEE 802's locally-administered bit, so it can never be a real vendor OUI |
| Password hash | `FAKEHASH<hex>` | `K`, `H` and `S` are not hex digits |
| Aadhaar | `0000 <4 digits> <4 digits>` | UIDAI never issues a number starting with 0 or 1 |
| Payment card | `0000 <digits>`, with the separators the number was written with | no card number starts with 0 |
| IBAN | `<country>00 <digits>`, written the same way | check digits are never 00 |
| US social security number | `000-<2 digits>-<4 digits>` | area 000 is never issued |
| PAN | `FAKEP<4 digits><letter>` | `E` is not a valid holder-type code in position 4 |
| AD machine account | `FAKEHOST<hex>$` | keeps the `$` suffix that makes it recognizable |
| Password | `FAKE-PASSWORD-<hex>` | `K` is not a hex digit, and it reads as a placeholder at a glance |
| GPP cpassword | `FAKE-CPASSWORD-<hex>` | contains `-`, which is not in the base64 alphabet, so it can never decrypt |
| Block entry | `tok-blocked-<hex>`, or `tok-blocked-name-<hex>` with the label `name` | opaque by design |
| Company's name at a provider, as in `acmebank.sharepoint.com` | `tok-blocked-tenant-<hex>` | opaque by design |
| Host without a domain in a link with a login | `tok-blocked-host-<hex>` | opaque by design |
| IP range over many networks | `tok-blocked-network-<hex>` | opaque by design |
| Base64 with sensitive data in it | `tok-blocked-encoded-<hex>` | opaque by design |
| Other token signed by itsdangerous | `tok-signed-<hex>` | opaque by design |

The word in `tok-blocked-<word>-<hex>` tells the model what the value is.
For your own entries you choose it: see
[Adding a label](../rules.md#adding-a-label). The program also uses
`domain`, `mac` and `number`, for one of those written in a form its usual
placeholder cannot take.

Placeholders made by v1.0.0 have 32 hex digits and no label. They stay as
they are and are restored.

## Properties worth relying on

**Stable.** The same real value always maps to the same placeholder for
the life of the engagement.

**Domains come back in lower case.** `ACME.LOCAL` and `Mail.AcmeCorp.com`
are restored as `acme.local` and `mail.acmecorp.com`. DNS doesn't care,
but a few things do: a Kerberos realm is case-sensitive, so a `krb5.conf`
or `kinit user@ACME.LOCAL` the model writes back can name `acme.local`
and fail to find the realm. Check the case before running those. If the
model itself writes the whole placeholder in capitals, as it often does
for a realm, the domain is restored in capitals. The name part of an email address is lower-cased the same way:
`Admin@AcmeCorp.com` comes back as `admin@acmecorp.com`. Names that can be
code, such as `currentTarget.id`, come back as written.

**Cannot be reversed.** Placeholders are random or simply numbered, never
calculated from the real value. Some keep a useful part on purpose, such
as the last number of an IPv4 address. This is also why `tokens remove`
followed by re-encountering the value produces a *different* placeholder.

**Only safe copied verbatim.** A placeholder has to be reproduced
character for character, from its most recent literal appearance. One
retyped from memory, fragmented into a bare subdomain plus suffix, or
swapped for a hand-typed `<angle bracket>` stand-in silently breaks
something downstream: an `Edit`'s `old_string` stops matching the real
file, or a report line traces back to nothing. The same applies to
placeholders you copy by hand.

**An unfamiliar placeholder is not a bug.** It is either a token doing
its job, or an over-redaction of something merely domain-shaped
(`config.live`, where `.live` is a real suffix). Either way the real
value is substituted before execution, on every response rather than
just the first, so the command runs correctly regardless. The real
filesystem is ground truth here, since the proxy only ever inspects API
traffic, which is why the memory note points the model at `Bash` and `Read`
rather than at reasoning around the token.

## Capacity limits

Two placeholder spaces are counter-allocated rather than random, and one
of them is finite:

- **IPv4 networks: 512 per engagement by default.** Each distinct real
  /24 gets one, all in `198.18.0.0/15`. A request that needs a 513th
  fails closed rather than reusing a placeholder, and the proxy's log
  names the fix: restart it with `--extended-ipv4-pool`, which adds
  65,536 more in `240.0.0.0/8`. A single /16 is 256 networks and fits;
  output that spans several /16s, such as a sweep of a whole `10.0.0.0/8`,
  needs the flag.
  Slots are not reused, so `tokens remove` does not free one. Turning
  the flag off again later is safe: placeholders already issued, in
  either range, keep working.
- **IPv6 networks: about 4.3 billion per engagement.** No realistic
  exhaustion risk.

Everything else is drawn at random from a space large enough that
collisions are handled by retry rather than being a design concern.
