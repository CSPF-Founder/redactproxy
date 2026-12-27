# Detector categories

There are 54 detector categories. Each can be enabled or disabled per
engagement:

```bash
redactproxy rules disable india_pii.pan     # one subcategory
redactproxy rules disable india_pii         # every subcategory under it
redactproxy rules enable  india_pii.pan
```

The authoritative list for the build you are running is
`redactproxy rules show`, which prints exactly these descriptions from
the same source. This page is that list, grouped.

> [!WARNING]
> The five `allowlist.*` categories work backwards from the rest.
> Disabling one makes **more** get redacted, not less. See
> [The allowlist categories](#the-allowlist-categories) below.

## Full list

### `ai_providers`

| Category | Detects |
|---|---|
| `ai_providers.anthropic` | Anthropic API keys. |
| `ai_providers.openai` | OpenAI API keys. |

### `allowlist`

| Category | Exempts from redaction |
|---|---|
| `allowlist.security_testing_services` | Out-of-band/security-testing callback services (burpcollaborator.net, interact.sh, webhook.site, etc.); these are the tester's OWN tooling, never the client's. |
| `allowlist.third_party_saas` | Specific third-party vendor products a client's own site actively integrates with (razorpay.com, zoho.in, engati.ai, etc.); see `wellknown.go`'s `thirdPartySaaSDomains` for the full list. This is a weaker judgment call than the other allowlist categories, since seeing one of these does reveal something about the client's tech stack, just not the client's identity. It is its own toggleable category for exactly that reason. |
| `allowlist.version_numbers` | Version numbers shaped like an IPv4 address (Oracle 11.2.0.4, WebLogic 10.3.6.0), kept readable when the words around them mark a version ("version", "<=", "fixed in", "and earlier"; "before"/"through"/"up to" only on a line about versions or vulnerabilities), so CVE matching still works. Still redacted once the same /24 shows up as a real address in the session. |
| `allowlist.web_infrastructure` | Common third-party CDN/font/analytics/widget hosts (jsdelivr.net, googletagmanager.com, clarity.ms, recaptcha.net, etc.); these are embedded on almost any scanned website, client's or not, and carry no client-identifying information in the hostname itself. See `wellknown.go`'s `webInfrastructureDomains` for the full list and what is deliberately excluded (customer-subdomain SaaS platforms like Zendesk and Okta, where the hostname itself is often the finding). |
| `allowlist.wellknown_platforms` | Well-known public dev platforms (github.com, npmjs.com, pastebin.com, stackoverflow.com, etc.); see `wellknown.go`'s `wellKnownPlatformDomains` for the full list. |

### `cicd`

| Category | Detects |
|---|---|
| `cicd.circleci` | CircleCI API tokens, personal and project. |
| `cicd.snyk` | Snyk API tokens. |
| `cicd.terraform` | Terraform Cloud/Enterprise API tokens. |
| `cicd.vault` | HashiCorp Vault tokens. |

### `cloud`

| Category | Detects |
|---|---|
| `cloud.artifactory` | JFrog Artifactory API tokens. |
| `cloud.aws` | AWS access key IDs (AKIA/ASIA-prefixed) and secret access keys (the 40-char value, when labeled by a nearby keyword like `aws_secret_access_key`). |
| `cloud.azure_storage_key` | Azure Storage account keys. |
| `cloud.cloudflare` | Cloudflare API tokens. |
| `cloud.digitalocean` | DigitalOcean API tokens. |
| `cloud.dockerhub` | Docker Hub access tokens. |
| `cloud.google_api_key` | Google API keys. |

### `collab`

| Category | Detects |
|---|---|
| `collab.slack_token` | Slack API tokens. |
| `collab.slack_webhook` | Slack incoming webhook URLs. |

### `comms`

| Category | Detects |
|---|---|
| `comms.sendgrid` | SendGrid API keys. |
| `comms.twilio` | Twilio account SIDs and API key SIDs. |

### `contact`

| Category | Detects |
|---|---|
| `contact.email` | Email addresses. At Gmail, Outlook and similar the name is replaced and the domain stays. Off, an address at a redacted domain still has its name replaced. |
| `contact.intl_phone` | Non-NANP international phone numbers, and UK numbers without +44 next to a word such as tel or mobile. |
| `contact.phone` | NANP-shaped (US/Canada) phone numbers, without separators only when written with +1 (+14155550100). |

### `encoded`

| Category | Detects |
|---|---|
| `encoded.base64` | Base64 text of 24 characters or more (also base64url, wrapped lines and PowerShell -EncodedCommand) that holds anything the other categories or your block entries would replace. The whole piece becomes one placeholder. |

### `financial`

| Category | Detects |
|---|---|
| `financial.card` | Payment card numbers: a known issuer's prefix and length, and a valid check digit (Luhn). |
| `financial.iban` | Bank account numbers (IBAN) with valid check digits. |

### `india_pii`

| Category | Detects |
|---|---|
| `india_pii.aadhaar` | Indian Aadhaar numbers (12 digits, with a valid check digit). Without spaces only near the word Aadhaar or UID. |
| `india_pii.pan` | Indian PAN numbers (Permanent Account Number, 10-character alphanumeric). |

### `network`

| Category | Detects |
|---|---|
| `network.domain` | Domain names and hostnames, bare or embedded in a URL, or written as an LDAP name (DC=corp,DC=acmebank,DC=com). |
| `network.internal_host` | Internal hostnames with no dot (appdbnode02), when they contain a digit and stand as the host of a URL or before a port after "@". |
| `network.ipv4` | IPv4 addresses. |
| `network.ipv6` | IPv6 addresses. |
| `network.mac` | MAC addresses, with colons or dashes, also without leading zeros as macOS prints them (0:50:56:b9:1c:7e). Cisco's form (0050.56a1.b2c3) only next to a word such as mac or arpa, or once the address is known. |

### `packages`

| Category | Detects |
|---|---|
| `packages.npm` | npm access tokens. |

### `payments`

| Category | Detects |
|---|---|
| `payments.razorpay` | Razorpay API keys, live and test. |
| `payments.stripe` | Stripe API keys, live and test, and webhook signing secrets (whsec_). |

### `secrets`

| Category | Detects |
|---|---|
| `secrets.bearer_token` | Opaque Bearer/API tokens and HTTP Basic credentials following an Authorization header, and application secrets by their names (JWT_SECRET, ENCRYPTION_KEY, refresh_token, machineKey). |
| `secrets.connection_string` | Database/service connection strings with embedded credentials. |
| `secrets.itsdangerous_token` | Flask itsdangerous-signed tokens (session/CSRF tokens), and Django sessions: the stored data and the session key. |
| `secrets.jwt` | JSON Web Tokens (JWTs). |
| `secrets.password` | Plaintext passwords labeled by a password-like key (DB_PASSWORD=..., "password": "...", password: ...), and unlabeled ones where a known tool or format puts them: a netexec login line ([+] DOMAIN\user:pass), -p on evil-winrm, netexec and similar tools, an Impacket target (domain/user:pass@host), sshpass -p, <password>...</password>, and key="DbPassword" value="...". Also the formats of curl -u, mysql -p, xfreerdp and rdesktop, cmdkey, net use, smbclient and other Samba tools (-U user%pass), ConvertTo-SecureString, wp-config.php, .netrc, .pgpass (on PostgreSQL ports), Oracle JDBC URLs, ipsec.secrets, Cisco type 7, SNMP community names, saved Wi-Fi keys, Windows autologon, LSA secrets from secretsdump, otpauth URLs, Jenkins secrets and Docker logins, and those in the output or options of LAPS, kerbrute, hydra, Metasploit, mimikatz, net user, psexec, schtasks, Redis and the OpenLDAP tools (ldapsearch -w). |
| `secrets.password_hash` | Password hashes (MD5/NTLM/SHA-1/SHA-256), only when labeled by a nearby keyword, in an LM:NT pair, after a pass-the-hash flag (-H, -hashes) after DOMAIN\user:, NetNTLMv1/v2 responses (user::DOMAIN:...), and crypt(3) hashes ($2b$, $1$, $5$, $6$, $y$, $argon2, $apr1$, $P$, $krb5tgs$, $DCC2$, MySQL, SQL Server, Cisco 8 and 9, SCRAM). Also NT hashes and Kerberos keys as Rubeus and mimikatz print or take them. A cracked password written after a hash, as hashcat --show writes it (hash:password, an NT/MD5 hash alone on its line included), is replaced too. |
| `secrets.pem_key` | PEM-armored private key blocks, also with the end cut off, and the private lines of a PuTTY key file. |
| `secrets.session_cookie` | Session cookie values after a well-known cookie name (JSESSIONID=, PHPSESSID=, connect.sid=, sessionid=, ..._session=), CSRF tokens (X-CSRF-Token, XSRF-TOKEN, csrfmiddlewaretoken, __RequestVerificationToken) and X-Amz-Security-Token. |
| `secrets.vendor_keys` | Other vendor-prefixed keys: Google OAuth, Hugging Face, Shopify, PyPI, Databricks, Slack app, Telegram and Discord bot tokens, Microsoft Entra client secrets, and the signature of an Azure SAS URL. |

### `us_pii`

| Category | Detects |
|---|---|
| `us_pii.ssn` | US social security numbers next to a label such as SSN, and everywhere after that. |

### `vcs`

| Category | Detects |
|---|---|
| `vcs.bitbucket` | Bitbucket app passwords/tokens. |
| `vcs.github` | GitHub personal access / OAuth tokens. |
| `vcs.gitlab` | GitLab tokens: personal, project and group access tokens, and deploy, runner, CI job, trigger and other tokens. |

### `windows_ad`

| Category | Detects |
|---|---|
| `windows_ad.gpp_cpassword` | Group Policy Preferences `cpassword` values, which anyone can decrypt: Microsoft published the AES key in its MS-GPPREF specification. |
| `windows_ad.login` | The domain and user name of a Windows login (`ACMEBANK\jdoe`), and both on their own once a tool, a label, a password or a hash proves that it is one. Names that are the same everywhere (administrator, NT AUTHORITY) stay readable. |
| `windows_ad.machine_account` | `$`-suffixed Active Directory machine/computer account names (e.g. `WORKSTATION01$`) in a `secretsdump.py`/pwdump line. |

## The allowlist categories

These five are exceptions, not detectors. They stop values from being
redacted, so **disabling one means more gets redacted, not less.**

They exist because it is genuinely useful for the model to recognize
infrastructure that carries no client identity: that a domain is GitHub
and it can therefore use the `gh` CLI, that a hostname is Google Tag
Manager rather than client infrastructure, that a callback domain is
Burp Collaborator and therefore your own tooling, likely an SSRF or RCE
test. Tokenize those and the model loses useful context.

Most engagements should leave all five enabled. The one worth
considering individually is `allowlist.third_party_saas`, since a vendor
domain does fingerprint the client's tech stack even though it does not
name the client. Disable that one alone on an engagement where even
that should stay hidden:

```bash
redactproxy rules disable allowlist.third_party_saas
```

`rules show` flags all five with a warning, and the proxy logs a
distinct message when one is disabled, so the inverted meaning is never
silent.

### Version numbers

`allowlist.version_numbers` covers a narrower case. A four-part version
such as `Oracle 11.2.0.4` or `plugin before 3.5.2.5` has the shape of an
IPv4 address, and vulnerability work depends on reading versions. Such a
number stays readable when the words around it mark it as a version:

- `version` or `ver` before it;
- a report label: `**Version:**`, `<version>`, `{"version": ...}`;
- `fixed in` or `prior to` before it, or `and earlier`, `or below`,
  `and later` after it, if the line also names software (`WebLogic prior
  to 10.3.6.0`) and speaks of no host: `scan 10.21.30.40 and later` is
  redacted;
- a comparison (`<`, `<=`, `>=`, `~>`) right after a product name, as in
  `WebLogic <= 12.2.1.3`;
- `before`, `through`, `up to`, `including`, `until` or a comparison, but
  only after a software word (`plugin`, `versions`, or CVE wording such
  as `affects`) and with no host word (`hosts`, `servers`, `subnet`,
  `via`, `pivot`) in between.

A public address must also start with a number of 30 or lower to be
taken for a version, since it leads to its owner: `Version: 54.210.11.12`
is redacted. Public addresses can start low too, so if the client's own
ranges do, add them with `rules block --regex '\b23\.45\.\d+\.\d+\b'`. A
block entry always wins over this exception.

An `==` and a table cell next to a `Version` column are not cues: an
address there stays redacted.

In a range, the end is treated like the start: `versions 2.3.15.1
through 2.3.32.1` stays readable, `10.20.30.1 through 10.20.31.254` is
redacted. The words must sit on the same line as the number, so an
inventory or log that puts an address next to a "Version" label is
still redacted.

A kept number stays protected: once its /24 network has been seen as a
real address, the same number is redacted. Three-part versions
(`2.4.49`) never look like an address and are never redacted. Disable
this category to redact every address-shaped number regardless:

```bash
redactproxy rules disable allowlist.version_numbers
```

## What is deliberately not detected

Some things are excluded on purpose, because a detector that fires on
innocent text does more harm than one that misses an edge case:

- **Bare apex domains on file-extension TLDs** (`.do`, `.ai`, `.rs`,
  `.sh`, `.py`). `main.rs` and `logo.ai` are far more often filenames.
  Use `rules block --domain` for these.
- **Reserved and documentation values.** `example.com`, RFC 5737
  documentation IP ranges and similar are excluded, since they are not
  sensitive data and tokenizing them just adds noise.
- **Internal hostnames with no dot, outside a host position.** A name
  like `appdbnode02` is redacted as the host of a URL or before a port
  after `@`, and only if it contains a digit. Mentioned in a sentence,
  or named without a digit (`fileserver`), it is an ordinary word to a
  regex. Use `rules block` for those.
- **Names and prose**, which have no shape at all. Use `rules block`.

See [Coverage and limits](../security/gaps.md) for the full picture.

## Adding a detector

New detectors are welcome, particularly for prose-shaped PII and for
Windows/AD artifacts. See CONTRIBUTING.md's "Adding a detector".
