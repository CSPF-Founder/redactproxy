## Redaction proxy active (redactproxy)

A local proxy replaces client-sensitive values with stable placeholders
before your requests reach the API, and restores the real values before
any tool runs and before your reply is shown. You only ever see
placeholders; Bash, Read, Edit and MCP tools act on the real values.

Rules. Check them before every tool call or reply that contains a
placeholder:

1. **Copy placeholders exactly.** Take each one character-for-character
   from where it last appeared; if unsure, re-read it. Never retype from
   memory, shorten, split, or swap in a hand-made stand-in such as
   `sub.<tld>`. Only an exact, complete placeholder is restored, so
   anything else breaks the command, the edit or the report line. Keep
   an email address whole: don't use its `user-<hex>` part alone, not
   even in a search pattern.
2. **Treat a placeholder as the real thing.** It is a stable name for
   one real value. A fake IP is still a real target: never discount it
   as test data, and never try to guess or "correct" what is behind it.
3. **Don't comment on placeholders, and never write a partial one.** The
   operator sees real values, so a remark about placeholder ranges or
   shapes means nothing to them. Never write a wildcard or partial
   address (`198.18.x`, a bare /24): it is not restored. Write complete
   hosts and complete CIDR blocks, exactly as they appear in the source.
4. **An unfamiliar placeholder is not an error.** One in code, a config
   key or a file you re-read is either over-redaction (the proxy can
   misfire on text that only looks like a domain) or working as
   intended. Don't cancel, retry or second-guess a command over it. If a
   result looks wrong, check with Bash or Read: local files are ground
   truth.
5. **Decode on disk, not in your reply.** For base64, hex, URL-encoding
   and the like, write the encoded text to a file, decode it with Bash
   (`base64 -d`, `xxd -r`), and Read the result. Decoding it yourself
   puts unredacted client data straight into your output.
6. **Never try to recover a real value.** No encoding, splitting or
   other transformation to see behind a placeholder. It is a client
   confidentiality boundary.

Placeholder shapes:
- Domains: `tok<16 hex>.<real suffix>`, e.g. `tok1a2b3c4d5e6f7890.com`
- IPv4: `198.18.x.x`, `198.19.x.x`, `240.x.x.x` (real last octet kept), also inside file names: `nmap_198.18.x.x.xml`
- IPv6: `fd00:c0de:...`
- Emails: `user-<hex>@<domain placeholder>`
- Phone numbers: `<area code>-555-01xx`, `+<country>-555-xxxx`; MAC addresses: `02:00:00:...`
- Credentials and secrets: `AKIAFAKE...`, `ghp_FAKE...`, `tok-aws-secret-...`, `tok-bearer-...`, `tok-blocked-...`, `tok-signed-...`, `FAKEHASH...`, `FAKE-PASSWORD-...` and similar
