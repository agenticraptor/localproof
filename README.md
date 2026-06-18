<div align="center">

# 🔒 localproof

### Prove a tool sent nothing to the internet — with a signed network receipt.

`localproof` runs **any** program inside a network-monitored sandbox and prints a
signed *privacy receipt*: every connection it tried to make, and whether a single
byte was allowed to leave your machine. Turn *"trust me, it's local"* into
**evidence** — and drop a verifiable badge in your README.

<img src="docs/badge-no-data-sent.svg" alt="localproof: no data sent" height="20">

[![CI](https://github.com/agenticraptor/localproof/actions/workflows/ci.yml/badge.svg)](https://github.com/agenticraptor/localproof/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/agenticraptor/localproof?sort=semver)](https://github.com/agenticraptor/localproof/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/agenticraptor/localproof.svg)](https://pkg.go.dev/github.com/agenticraptor/localproof)
[![Go Report Card](https://goreportcard.com/badge/github.com/agenticraptor/localproof)](https://goreportcard.com/report/github.com/agenticraptor/localproof)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

</div>

---

> **Try it in one line — no install, no signup, no config:**
>
> ```bash
> go run github.com/agenticraptor/localproof/cmd/localproof@latest run -- curl https://example.com
> ```

<!--
  📸 Replace this block with a 15–20s screen-capture GIF: run localproof on a
  tool that phones home, watch the red "● blocked" lines stream in, then the
  green "✓ No data left this machine" verdict. The hero GIF is the single
  biggest driver of stars — record it once, drop it at docs/demo.gif, then
  uncomment:

  <p align="center"><img src="docs/demo.gif" alt="localproof demo" width="760"></p>
-->

```text
 🔒 localproof  block · network namespace (airtight)
 running: curl -sS https://example.com

   ● blocked  https   example.com:443                    +0.0s
 curl: (56) Received HTTP code 403 from proxy after CONNECT

 ╭─────────────────────────────────────────────╮
 │  ✓  No data left this machine  (1 blocked)   │
 ╰─────────────────────────────────────────────╯

 hosts contacted:
   → example.com

 totals: attempts=1 blocked=1 allowed=0 failed=0  out=0B in=0B  exit=56
 signed: ed25519 · key f605-ae4d-b4a4-7f30

 receipt written to localproof-receipt.json
```

## The "trust me, it's local" problem

Half the privacy-respecting tools you install *say* they're local. A few of them
quietly aren't. You can't tell the difference from a README — "no telemetry" is a
vibe, not a fact you can check.

localproof turns the vibe into a receipt:

- **Run anything through it.** `localproof run -- <your tool>` wraps the program,
  watches every outbound connection, and by default **blocks all of them** — so
  it proves what a tool *tried* to do without letting it actually phone home.
- **Get a signed receipt.** Every destination, every byte count, blocked or
  allowed, in a tamper-evident JSON you (or anyone) can `verify`.
- **Show it off.** Generate an SVG badge that says <img src="docs/badge-no-data-sent.svg" alt="no data sent" height="18"> and back it with the receipt.

Two audiences, one tool: **paranoid users** who want to verify a claim, and
**honest authors** who want to prove theirs.

## Why you'll like it

- **It blocks by default.** Egress is denied unless you opt in, so the very first
  run is a real test, not a passive monitor. `--observe` flips it to forward-and-measure when you want to *see* what a tool talks to.
- **Airtight on Linux.** `--isolate` runs the program in a network namespace with
  no route off the machine — even a tool that ignores proxy settings physically
  can't reach the internet. (See the honest [trust model](docs/trust-model.md).)
- **Receipts you can verify.** Signed with ed25519 over a canonical encoding.
  Edit one field and `localproof verify` fails. Pin an author's key to prove
  *who* produced it.
- **A badge that means something.** `--badge badge.svg` emits a self-contained
  SVG for your README — green only when nothing left the machine.
- **Speaks the proxy protocols tools already use.** HTTP, HTTPS (CONNECT), and
  SOCKS5, so curl, wget, npm, pip, Go, Node, and friends just work.
- **One static binary.** No runtime, no daemon, and localproof itself makes **no
  network connections** — ever.

## Install

### `go install`

```bash
go install github.com/agenticraptor/localproof/cmd/localproof@latest
```

### Pre-built binaries

Grab a binary for your OS/arch from the
[**Releases**](https://github.com/agenticraptor/localproof/releases) page.

### Homebrew (macOS / Linux)

```bash
brew install agenticraptor/tap/localproof
```

> Available once the Homebrew tap is published — see the note in
> [`.goreleaser.yaml`](.goreleaser.yaml) to enable it.

### From source

```bash
git clone https://github.com/agenticraptor/localproof
cd localproof
make install
```

## Quickstart

```bash
# 1. Prove a tool makes no network calls (blocks + records everything)
localproof run -- ./my-tool --help

# 2. Airtight on Linux, and emit a README badge
localproof run --isolate --badge badge.svg -- ./my-tool build

# 3. See what an installer actually talks to
localproof run --observe -- npm install

# 4. Verify a receipt someone handed you (non-zero exit on failure → CI-friendly)
localproof verify localproof-receipt.json --pubkey <their-public-key>

# 5. Check what localproof can do on your machine
localproof doctor
```

Full flags, the JSON schema, and the trust model are in [**docs/**](docs/):
[usage](docs/usage.md) · [how it works](docs/how-it-works.md) ·
[trust model](docs/trust-model.md) · [receipt schema](docs/receipt-schema.md).

## The receipt

Every run writes a signed JSON receipt. Here's one for a tool that tried to reach
out and was blocked:

```json
{
  "body": {
    "schema": "localproof/receipt@1",
    "command": ["curl", "-sS", "https://example.com"],
    "mode": "block",
    "enforcement": "linux-netns",
    "exit_code": 56,
    "events": [
      { "seq": 1, "protocol": "https", "host": "example.com", "port": 443,
        "action": "blocked", "bytes_out": 0, "bytes_in": 0 }
    ],
    "summary": { "attempts": 1, "blocked": 1, "allowed": 0, "bytes_out": 0,
                 "distinct_hosts": ["example.com"] }
  },
  "signature": { "algorithm": "ed25519", "public_key": "5Koxx…", "hash": "5bb2…",
                 "signature": "9P6z…" }
}
```

```bash
$ localproof verify localproof-receipt.json
✓ receipt is valid
  signature   ed25519, intact
  signed by   f605-ae4d-b4a4-7f30
  ...
Verdict: ✓ no data left the machine.
```

## Add the badge to your README

```bash
localproof run --isolate --badge badge.svg -- ./your-tool   # writes badge.svg + receipt
```

```markdown
![localproof](badge.svg)
```

The badge tells the truth about *which* guarantee you earned, and it's derived
from the **signed** receipt — so a hand-edited JSON can't mint a green one:

| Badge | When |
|-------|------|
| <img src="docs/badge-no-data-sent.svg" alt="no data sent" height="18"> | airtight `--isolate` run, nothing left the machine |
| <img src="docs/badge-no-egress.svg" alt="no egress observed" height="18"> | cooperative proxy run, no egress observed |
| <img src="docs/badge-egress.svg" alt="bytes sent" height="18"> | something was sent (observe / allow) |
| <img src="docs/badge-unverified.svg" alt="unverified" height="18"> | receipt is unsigned or tampered |

Commit the receipt next to the badge so anyone can re-check the claim with
`localproof verify`.

## How it works (in three lines)

1. localproof points the program at a built-in loopback proxy via proxy
   environment variables and records every connection it makes.
2. In block mode it refuses to forward (nothing leaves); `--isolate` adds a Linux
   network namespace so even non-cooperating tools have no route out.
3. It signs the resulting receipt with ed25519, so it's tamper-evident.

Details, with a diagram, in [docs/how-it-works.md](docs/how-it-works.md).

## What it proves — honestly

`--isolate` on Linux is **airtight**: no route off the machine. The default proxy
mode is an honest, **cooperative** guarantee — it names and blocks what a tool
tries to do, and works everywhere, but a program that deliberately ignores proxy
settings and opens raw sockets could bypass it (pair it with `--isolate` or your
OS sandbox for an adversarial guarantee). A signature proves a receipt is
unaltered and who signed it — not that the signer was honest, so for untrusted
software the move is to run localproof **yourself**.

We document the limits on purpose: a privacy tool that overclaims is worse than
none. The full breakdown is in [docs/trust-model.md](docs/trust-model.md).

## Privacy

localproof runs entirely on your machine and **makes no network connections of
its own** — no telemetry, no update checks, nothing. It reads no files beyond the
receipt/key paths you point it at, and the only traffic it ever forwards is what
you explicitly allow with `--observe` or `--allow`. (Yes, localproof passes its
own test.)

## Contributing

Contributions are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Good
first issues include a transparent-proxy mode for tools that ignore proxy env
vars, macOS/Windows airtight sandboxing, and a `localproof diff` for receipts.
Because this is a trust tool, please never weaken a guarantee without documenting
it. Also read our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE) © localproof contributors.
