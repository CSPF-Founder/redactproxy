# Install

redactproxy is a single binary with no runtime to install and no
database server to run.

## Download

Ready-made binaries for Linux, macOS and Windows are on the
[Releases](https://github.com/CSPF-Founder/redactproxy/releases/latest)
page. On Linux:

```bash
v=v1.0.1
url=https://github.com/CSPF-Founder/redactproxy/releases/download/$v
curl -LO $url/redactproxy-$v-linux-amd64.tar.gz
curl -LO $url/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf redactproxy-$v-linux-amd64.tar.gz
sudo install redactproxy-$v-linux-amd64/redactproxy /usr/local/bin/
```

Set `v` to the newest version on that page. For another machine, replace
`linux-amd64` with one of these:

| Machine | Name |
|---|---|
| Linux on ARM | `linux-arm64` |
| Mac with Apple silicon | `darwin-arm64` |
| Mac with Intel | `darwin-amd64` |
| Windows | `windows-amd64` (a `.zip`) |

On a Mac, check the download with `shasum -a 256 -c SHA256SUMS
--ignore-missing` instead of `sha256sum`.

## With `go install`

This and the next way need [Go](https://go.dev/dl/) 1.26.6 or newer.

```bash
go install github.com/CSPF-Founder/redactproxy/cmd/redactproxy@latest
```

## From a clone

Use this if you plan to change anything, or want the `make` targets.

```bash
git clone https://github.com/CSPF-Founder/redactproxy.git
cd redactproxy
make install        # builds into $(go env GOPATH)/bin
```

## Check your shell can find it

```bash
redactproxy version
```

If that comes back "command not found", the folder holding the binary
(`$GOPATH/bin` for `go install`) isn't on your `PATH`. Add it, or from a
clone run `make build` and use `./bin/redactproxy` everywhere
`redactproxy` appears in this manual.

`redactproxy version` prints the build the binary was made from. For a
download, or a binary from `go install ...@v1.2.3`, that's the release
version; for one built from a clone it has the commit in it, as in
`v1.0.1-0.20261225120919-0285e92b9b77`, or is `(devel)`. Include it in
any bug report.

Try it now: `redactproxy check scan.txt` shows a file as the provider
would see it. Nothing is sent.

## Upgrading

Install the new version the same way. Your engagements, rules and saved
placeholders carry over. Then, in each engagement folder:

1. Run `redactproxy memory --update ./CLAUDE.md` (or `./AGENTS.md`) to
   refresh the placeholder note.
2. Run `redactproxy rules validate`.
3. Restart the proxy and start a new conversation. Do the same if you go
   back to an older version.

## For a team

`make dist` cross-compiles a stripped static binary per platform into
`dist/`:

```bash
make dist            # linux/darwin/windows, amd64/arm64
```

Those are meant to be copied straight onto a team member's machine.
They carry the version stamp from the nearest git tag, so
`redactproxy version` still answers usefully on a machine that never
had the source.

## What it needs at runtime

Nothing beyond a writable data directory, `$HOME/.redactproxy` by
default. See [Engagements and storage](./engagements.md).

Next: [Your first engagement](./quickstart.md).
