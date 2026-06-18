# Usage

localproof has five commands: `run`, `verify`, `badge`, `keygen`, and `doctor`.
The one you'll use constantly is `run`.

## `localproof run`

Run a program with its network traffic routed through localproof and write a
signed privacy receipt.

```bash
localproof run [flags] -- <command> [args...]
```

Everything after `--` is the command to wrap. (You can usually omit the `--`;
localproof stops parsing its own flags at the first non-flag argument.)

### What it does

1. Starts a loopback capture proxy and points the program at it via the standard
   proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, …).
2. Runs your command, streaming each connection attempt live.
3. Writes a signed receipt (default `localproof-receipt.json`).

### Modes

| Flag | Behavior |
|------|----------|
| *(default)* | **Block.** Deny all egress; record every attempt. Proves nothing was sent. |
| `--observe` | Forward and measure traffic. Use it to learn what a tool talks to. |
| `--allow host` | Permit a specific host even in block mode. Repeatable. A leading dot (`.example.com`) also matches subdomains. |
| `--isolate` | **Linux only.** Run inside a network namespace with no route off the machine — airtight, even for programs that ignore proxy settings. |

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-o, --out` | `localproof-receipt.json` | Where to write the receipt (empty to skip) |
| `--badge` | *(none)* | Also write an SVG badge to this path |
| `--sign` | `true` | Sign the receipt (`--sign=false` to skip) |
| `--key` | config dir | Signing key file to use |
| `--quiet` | `false` | Suppress the live view and summary (still writes the receipt) |
| `--no-color` | `false` | Disable colored output |

### Examples

```bash
# Prove a CLI tool makes no network calls
localproof run -- ./my-tool --help

# Airtight on Linux, and drop a badge for the README
localproof run --isolate --badge badge.svg -- ./my-tool build

# See what an installer actually talks to
localproof run --observe -- npm install

# Allow only the package registry, block everything else
localproof run --allow registry.npmjs.org -- npm install

# Quiet mode for scripts (writes the receipt, prints nothing)
localproof run --quiet -o ci-receipt.json -- ./build.sh
```

The live view and the summary are written to **stderr**, so the wrapped
program's stdout passes through untouched and stays pipeable.

### Exit code

`localproof run` exits with the wrapped program's exit code, so it is
transparent in scripts and pipelines.

## `localproof verify`

Check that a receipt has not been modified since it was signed and that its
signature is valid.

```bash
localproof verify receipt.json
localproof verify receipt.json --pubkey <base64>        # require a specific signer
localproof verify receipt.json --pubkey-file author.pub
localproof verify receipt.json --quiet                  # only set the exit status
```

Exit status is non-zero on any failure (bad signature, tampering, missing
signature, or wrong key), so `verify` is safe to drop into CI.

## `localproof badge`

Render a self-contained SVG badge — no network calls, no external assets.

```bash
# Derive the badge from a receipt (green when nothing was sent)
localproof badge --receipt localproof-receipt.json -o badge.svg

# Or set it explicitly
localproof badge --label localproof --message "100% local" --color brightgreen -o badge.svg
```

Named colors: `brightgreen`, `green`, `yellowgreen`, `yellow`, `orange`, `red`,
`blue`, `lightgrey` — or any `#hex` value.

## `localproof keygen`

Create the ed25519 key used to sign receipts.

```bash
localproof keygen                 # writes to your config dir
localproof keygen -o ./ci.key     # custom location
localproof keygen --force         # overwrite an existing key
```

The key location can also be set with the `LOCALPROOF_KEY` environment variable.
Publish the printed **public key** so others can verify your receipts.

## `localproof doctor`

Report what localproof can do on this machine — proxy capture, network-namespace
isolation, your signing key — and run a quick capture self-test.

```bash
localproof doctor
```

## `localproof version`

```bash
localproof version
# localproof 0.1.0 (commit abc1234, built 2026-06-16T...)
```
