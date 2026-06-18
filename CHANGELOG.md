# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-06-17

### Added

- `localproof run -- <command>`: run any program with its network traffic routed
  through a built-in capture proxy (HTTP, HTTP CONNECT, and SOCKS5). Every
  connection attempt is recorded with its destination, protocol, byte counts,
  and whether it was blocked or allowed.
- **Block mode (default):** deny all egress and record every attempt. `--observe`
  forwards and measures traffic instead; `--allow host` permits specific
  destinations (a leading dot matches subdomains).
- **Airtight `--isolate` (Linux):** run the program inside a user + network
  namespace with no external route, so even a program that ignores proxy
  settings physically cannot reach the network.
- **Enforcement-aware verdicts:** the strong "no data left this machine" claim
  (in the live summary, `verify`, and the badge) is reserved for airtight
  `--isolate` runs. A cooperative proxy run with no observed egress reports "no
  egress observed" with an explicit caveat, so the tool never overstates its
  guarantee.
- **Signed privacy receipts:** a structured JSON receipt signed with ed25519
  over a canonical encoding, so it is tamper-evident. A signing key is created
  on first use under your config directory.
- `localproof verify <receipt>`: check a receipt's integrity and signature,
  optionally pinned to an expected public key. Non-zero exit on failure, for CI.
- `localproof badge`: generate a self-contained SVG badge for your README,
  derived only from a **signed, verified** receipt (an unsigned or tampered
  receipt yields a grey "unverified" badge); `--pubkey` pins the expected signer.
- `localproof keygen`: create and manage an ed25519 signing key.
- `localproof doctor`: report platform capabilities and run a capture self-test.
  Namespace availability is checked with a real probe rather than guessed from
  sysctls.
- Single static binary with no runtime dependencies; builds for macOS, Linux,
  and Windows (amd64 + arm64). Makes no network connections of its own.

### Security

- Sanitize untrusted hostnames and request details (from the wrapped program,
  e.g. SOCKS5 domain bytes) before storing or printing them, stripping C0/C1
  control characters, line/paragraph separators, and bidi overrides to prevent
  terminal-escape injection on both the capture and display paths.
- Set `CLOEXEC` on the isolate control pipe so a wrapped program cannot inherit
  it and forge or suppress events on the channel the parent trusts.
- Bound receipt file reads (`verify`, `badge`) against hostile/oversized files,
  and never forward to an empty/unparseable destination.
- The capture proxy force-closes in-flight connections on shutdown, so a
  long-lived connection can never hang the run or prevent the receipt write.

[Unreleased]: https://github.com/agenticraptor/localproof/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/agenticraptor/localproof/releases/tag/v0.1.0
