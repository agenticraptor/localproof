# Contributing to localproof

Thanks for your interest in contributing! localproof aims to be a small, fast,
focused, dependency-light tool with an **honest** trust model — contributions
that keep it that way are especially appreciated.

## Getting started

```bash
git clone https://github.com/agenticraptor/localproof
cd localproof
go mod tidy        # fetch dependencies & populate go.sum
make build         # build into ./bin/localproof
make test          # run the unit tests
./bin/localproof doctor
```

Requirements:

- Go 1.22 or newer
- (optional) [`golangci-lint`](https://golangci-lint.run/) for `make lint`
- (optional) [`goreleaser`](https://goreleaser.com/) for `make snapshot`

## Development workflow

1. Fork the repo and create a feature branch from `main`.
2. Make your change, with tests where it makes sense.
3. Run the full check suite locally:
   ```bash
   make fmt vet test
   ```
4. Open a pull request. Fill in the PR template and link any related issue.

CI runs `gofmt`, `go vet`, `golangci-lint`, and the test suite on Linux, macOS,
and Windows. All checks must pass before review.

## Architecture at a glance

localproof keeps the system-specific code small and isolates the pure logic so
it stays testable:

- `internal/proxy` — the capture engine. A loopback proxy that understands HTTP,
  HTTP CONNECT, and SOCKS5, records each attempt, and blocks or forwards it
  per policy. Pure and unit-tested.
- `internal/sandbox` — runs the wrapped program with traffic routed to the
  proxy. The cross-platform path (`sandbox.go`) sets proxy env vars; the Linux
  path (`sandbox_linux.go`) re-execs into a network namespace for airtight
  isolation. The non-Linux stub lives in `sandbox_other.go`.
- `internal/receipt` — the receipt data model plus ed25519 signing and
  verification over a canonical JSON encoding.
- `internal/badge` — self-contained SVG badge generation.
- `internal/render` — the live terminal view and the verdict summary.
- `internal/cli` — the cobra command wiring (`run`, `verify`, `badge`,
  `keygen`, `doctor`).

If you add behavior, prefer to put the logic in a pure function in `proxy`,
`receipt`, or `badge` (easy to test) and keep the system calls thin.

## Guarantees come first

Because localproof is a trust tool, a few rules are non-negotiable:

- **Never silently weaken a guarantee.** If a change could let traffic escape a
  mode that should capture or block it, it must be documented in
  [docs/trust-model.md](docs/trust-model.md) and called out in the PR.
- **The proxy must default to closed.** In block mode, an unrecognized or
  un-allowlisted destination is blocked, never forwarded.
- **Receipts must stay deterministic.** The canonical body encoding is hashed
  and signed; don't introduce map iteration or other nondeterminism into
  `receipt.Body`.

## Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/). This keeps
the generated changelog readable and drives semantic-version bumps.

```
feat: add a SOCKS5 UDP-associate path
fix: count bytes on the response leg of a forwarded request
docs: clarify the macOS guarantee in the trust model
test: cover the allowlist dot-suffix matcher
chore: bump lipgloss to v0.13.1
```

## Good first issues

- Add a transparent-proxy mode (pf/iptables redirect) so tools that ignore proxy
  env vars are captured without `--isolate`.
- macOS sandbox integration (`sandbox-exec` profile) for an airtight mode there.
- A `--json` summary written to stdout for piping in CI.
- Receipt diffing: `localproof diff old.json new.json`.

## Reporting bugs & requesting features

Use the [issue templates](https://github.com/agenticraptor/localproof/issues/new/choose).
For anything security-related, please follow [SECURITY.md](SECURITY.md) instead
of opening a public issue.

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](LICENSE).
