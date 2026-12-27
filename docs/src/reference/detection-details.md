# Detection details

The exact rules behind [Coverage and limits](../security/gaps.md): what
exactly is found, what is not, and what to do about it. Read that page
first. To see what happens to your own data, run it through
`redactproxy check`.

## Base64

Base64 is decoded and checked. Decode what is listed here under "not
decoded" on your own machine first.

A piece of 24 characters or more is decoded, wrapped lines are joined,
and the text is checked like any other. If it holds sensitive data, the
whole piece becomes one placeholder, which is swapped back byte for byte.
This covers Kubernetes secrets, a `.env` piped through `base64`, base64
values in Terraform state, and PowerShell's `-EncodedCommand`.

Not decoded:

- hex and `xxd` dumps, gzip and other compressed or encrypted data, and
  base64 inside base64;
- pieces under 24 characters, and pieces broken up by quotes or `>`
  marks, such as a string split over several lines of source code;
- base64 with its `+` or `/` URL-encoded (`%2B`, `%2F`);
- text in single-byte encodings other than Windows-1252 and Latin-1, such
  as Windows-1251, and anything else that decodes to mostly binary data,
  such as an image or a certificate;
- the rest of a very long piece. The first 1 MB of decoded text is
  checked, and the proxy's console says so when a piece is longer.

The placeholder note (`CLAUDE.md` or `AGENTS.md`) asks the model to
decode with a shell command and show only what it needs, so that the
decoded text is redacted like any other. See
[the CLAUDE.md note](../claude-code.md#the-claudemd-note). To switch the
check off, run `rules disable encoded.base64`; see
[Rules](../rules.md#base64).

## Escaped text

Ordinary escaping is read through: text inside a JSON string, a log line
with `\n` written out, `%20`-style URL escapes and HTML entities.
`\n10.1.2.3`, `https:\/\/host` and `\"password\":\"...\"` are all
detected. Phone, card and ID numbers written this way, such as
`212%20736%205000`, are found too, and come back exactly as they were
written.

Not read through:

- an IPv6 address with its colons escaped
  (`2001%3Adb8%3A%3A1`);
- a `+` for a space;
- UTF-16 text outside base64.

## Passwords

Add a password with `rules block` if it is unusual and you know it. A
password has no shape, so it is found by its label or by the tool that
printed it; [Detector categories](./categories.md) lists both.

An unquoted password (`password=...`) may be missed or only partly found:

- one that starts with `$` is taken for a variable, and one that starts
  with `/` for a path, unless it has a digit, a symbol and no second `/`;
- one that contains `;`, `&`, `,`, `<`, `>`, a space, or a `)`, `]` or
  `}` without its opening bracket, is taken to end there;
- one made only of letters (`changeme`) is taken for a name in code, unless
  they are clearly random.

In quotes these are found (`password="Win;ter,2025"`), but the first point
stays the same.

In a link (`https://bob:...@host`, any scheme) and in a database
connection string, the password is replaced whatever it looks like. Its
plain and its URL-encoded spelling are both found, each with a placeholder
of its own.

In a sentence ("the password is ...", "logged in with ...") and after
`pass=`, a password is found if it looks like one: letters with digits or
symbols. Once recognised it is hidden everywhere, also on its own and in
earlier messages, unless it is under six characters, of one kind, such as
`changeme`, an ordinary word or the name of a product (`Welcome`,
`Zabbix`), or a name in code.

## Domains

In each case below, `rules block --domain` redacts the client's domain in
every spelling.

### Endings that are also file types

Add the client's domain if it ends in `.do`, `.ai`, `.rs`, `.sh`, `.py`, `.pm`
or another file type. On its own such a name is not detected, because
`main.rs` and `logo.ai` are far more often file names.

Subdomains and URLs on these endings are detected. A name on `.ai` or
`.in` is also detected before a colon or a query (`acme.in: 10.1.2.3`),
where it is a host more often than a file.

### Domains that read as code

`errors.Is`, `log.info`, `p.Internal` and `r.mu` have the shape of a
domain. These are left alone:

- a lower-case name with a capitalised ending, a one-letter name, and a
  logger's `.info`, unless written as a URL or email host, or followed by
  a path or a port. Common endings such as `.com` and `.io` are never
  read this way;
- the names of .NET, Java and Android types and packages
  (`System.IO.File`, `java.net.URL`, `org.apache.commons.io`).

Once a domain has been seen as a host, it is redacted in every spelling.

Endings that are single companies' own (`.barclays`) or everyday words in
code (`.map`, `.inc`, `.zip`) are not detected at all.

### Unusual internal endings

Add an internal domain if it ends in `.home`, `.private`, `.domain` or
`.test`. Those are everyday words in code, so they are not detected on
their own. The usual internal endings, such as `.local`, `.corp`, `.lan`,
`.internal` and `.intranet`, are.

### Domains in paths and file names

A domain that is a folder in a path, as in
`/home/you/acme-bank.com/notes`, is redacted only if it is on your block
list, or if the proxy has seen `acme-bank.com` somewhere else, in the
same request or earlier.

A domain joined to a `_`, as in a tool's output file
(`scan_portal.acmebank.com_80.txt`), is redacted on `.com` and on
two-part endings such as `.co.uk`. Other endings are also names of
members in code (`self.org_id`), so there it is redacted once the domain
has been seen elsewhere. So is one with a `-` behind it
(`acmebank.com-backup.sql`).

At providers such as SharePoint, Slack and Microsoft 365 the company's name
is in the address (`acmebank.sharepoint.com`). It is redacted once
`acmebank.com`, or another ending, has been seen, and from then on also
where it stands on its own. Everyday words and names under four letters
are left alone: use a block rule for those.

A OneDrive link has the person's address in its path
(`acmebank-my.sharepoint.com/personal/jane_roe_acmebank_com/`). That part
is always redacted, and once it has been seen, also on its own. Without
the host (`/personal/jane_roe_acmebank_com/`) it is redacted once the
domain is known.

### Cloud host names

The client's address written in a cloud host name is replaced, the same as
on its own, and so is the domain: `ip-10-42-7-19.ec2.internal` becomes
`ip-198-18-0-19.tok….internal`. In
`ec2-54-210-11-12.compute-1.amazonaws.com` Amazon's own part stays
readable.

## Host names and accounts without a dot

Add a host name with no dot (`fileserver`) with `rules block`. It is an
ordinary word outside a URL or an `@host:port`. The same goes for the
server in a Windows share (`\\FILESRV01\finance`).

A Windows login is found in capitals (`ACMEBANK\jdoe`), with the domain's
full name (`acmebank.com\jdoe`), and in any spelling where a tool or a
label shows that it is one. `ACMEBANK\nwilson` could also be a line break,
so on its own it is found once `ACMEBANK` is known as a domain or is on
your block list.

Alone in a sentence, a login is hidden in that place. Both names are also
hidden on their own once there is proof: a tool's login line, a label such
as `User:`, a password or hash behind it, or a domain that is known or on
your block list. Everyday words (`mark`), products (`veeam`) and names
under four letters are not searched for. Names that are the same
everywhere (`Administrator`, `NT AUTHORITY`) stay readable.

Reserved documentation names and addresses are left alone on purpose. See
[What is deliberately not detected](./categories.md#what-is-deliberately-not-detected).

At Gmail, Outlook and other large mail providers the name is replaced and
the domain stays readable. Addresses such as `noreply@` and `support@` are
left alone.

## Addresses in file names, and version numbers

An address joined to a `_`, as tools name their output files
(`nmap_10.1.2.3.xml`, `10.1.2.3_scan.txt`), is replaced and restored like
any other.

Two kinds of name stay readable until their network has been seen
elsewhere, because the number is nearly always a version: Debian and RPM
packages (`foo_1.2.3.4_amd64.deb`) and `version_1.2.3.4`. For version
numbers in text, see [Version numbers](./categories.md#version-numbers).

An address written with underscores (`scan_10_1_2_3.txt`) and a reverse
DNS zone (`2.1.10.in-addr.arpa`) are replaced once the network is known,
from an ordinary address anywhere in the engagement. In a longer row of
numbers (`2024_10_1_2_3`) the first stays as it is.

The same goes for an address joined to a word (`host10.1.2.3`) or written
with dashes (`scan_10-1-2-3.xml`).

## Spelling variants of blocked names

Spell a `rules block` entry as your data does. Letter case, spacing,
zero-width characters and soft hyphens are allowed for. A multi-word
entry also matches `Acme_Corp`, `Acme-Corp` and the URL and HTML forms of
a space; see [Rules](../rules.md). A letter such as the `ü` in `Müller` is
also found as `%C3%BC`, `&uuml;`, `\u00fc` or a `u` with a separate accent.

Add these as entries of their own if your data has them:

- lookalike letters from another alphabet;
- a multi-word name written joined up (`AcmeCorp`).

The name in an email address is redacted with the address. Once the
address has been seen, a name such as `jane.roe` is also redacted on its
own, as in `/home/jane.roe/`. A name without a dot (`jroe`) is, once the
model has used it on its own, as in `ls /home/jroe`. Everyday words, common
names such as `admin` and names under four letters are left alone. Block
a name if it matters.

## The folder path, by agent

Name the folder after an engagement code, and none of this matters.

| Agent | What happens to the folder path |
|---|---|
| Claude Code | A name built from it is sent, in the `system` field |
| OpenCode, Messages API | The full path is in the `system` field; the request is refused if it matches a rule |
| OpenCode, Chat Completions | Redacted where it matches a rule |
| Another agent | Depends on the agent; assume it is not rewritten on the Messages API |

Claude Code sends the path in more than one place:

- **The environment details in `messages`**, and, in auto mode, the
  `safeguards` field. Both are scanned, so the path is redacted there
  wherever it matches a detector or a block entry.
- **The project-memory directory name in the `system` field**, built from
  the path with every `/` and `.` turned into `-`:
  `~/clients/acme-bank-pentest` becomes
  `-home-you-clients-acme-bank-pentest`. This one is not rewritten. A
  folder named after a domain, such as `acme-bank.com`, no longer looks
  like a domain there.

The wizard warns about such a folder when you set up, and the proxy at
startup and on every rule reload. For a folder set up only for OpenCode
on Chat Completions it is a note. Even there, only a company name you
added as a rule is redacted, and Claude Code run in the same folder later
would send it.

## Request parts that are not scanned

Keep sensitive data out of these. They go to the API as sent.

### Messages API

The `system` field has its own rule; see
[The Messages API system prompt](../security/gaps.md#the-messages-api-system-prompt).
Besides that:

- **MCP server and tool names.** A tool is named
  `mcp__<server>__<tool>`, and the name is an identifier the API matches
  on, so it cannot be rewritten. The tool's description and schema text
  are scanned.
- **The description and schema of every other tool**, that is, one whose
  name does not start with `mcp__`. For Claude Code these are its own
  built-in tools. Another agent's own tools are not scanned here either.
- **Signed thinking blocks**, which go back as the model wrote them; see
  [`thinking` blocks](../security/gaps.md#thinking-blocks).
- **Parts created on the provider's side:** `server_tool_use`, web search
  and code execution results, citations of a web search, and compaction. They hold
  placeholders only, unless the conversation was started without the
  proxy: then begin a new one.
- **`mcp_servers`**, the API-side MCP connector: its URLs and
  authorization tokens. Claude Code's ordinary local MCP servers do not
  use this field.
- **`stop_sequences`** and **`metadata`**.
- **Claude Code's own settings and protocol values:** `thinking`,
  `context_management`, `output_config`, `tool_choice` and the model
  name.

Any other top-level field, such as one from a newer API feature, has its
text scanned. An unknown field inside the parts above is sent as it is; if
it holds something the proxy would redact, the console says so once.

### Chat Completions

- **Tool and function names.** The model calls a tool by name, so it
  cannot be rewritten. Descriptions and schema text are scanned.
- **A `response_format` schema**, which is the agent's own output
  schema, and the model name.
- **The names of unrecognized fields that hold no text:** a number, a
  boolean, null, or a list or object of only those. They pass; an
  unrecognized field with a string anywhere in it blocks the request.
- **A tool schema's `pattern`** and the other keywords that decide what
  validates. Rewriting them would change which calls are valid.

## Values restored in another form

Check these where the exact spelling matters. They are the same value,
written another way:

- Domains and email names come back in lower case. A Kerberos realm is
  case-sensitive; see
  [Placeholder shapes](./placeholders.md#properties-worth-relying-on).
  Names that can be code, such as `currentTarget.id`, come back as
  written.
- An IPv6 address with some of its zeros left out in an unusual way comes
  back in its shortest form.
- A MAC address in mixed case comes back in lower case.

## Over-redaction

Fix a false match for good with `rules allow`, and drop the mapping
already made with `tokens remove`. Commands still work either way,
because the real value is put back. The model may misread a hidden
version number; `rules allow` fixes that too.

The proxy has no notion of code structure, so something merely
domain-shaped can get replaced. Two common code shapes are left alone:

- names that look like file names on an ending that is also a domain
  ending (`main.rs`, `server.py`, `table.style`);
- method calls whose name is also a domain ending (`datetime.now()`,
  `subprocess.run(...)`, `m.group(1)`), recognized by the `(` that
  follows.

Plain attribute access (`config.live`, `user.email`) has no such signal
and can still be replaced.
