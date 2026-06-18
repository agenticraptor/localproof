# Security Policy

## Supported versions

The latest released minor version receives security fixes. Please upgrade to the
most recent release before reporting an issue.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Instead, use GitHub's private vulnerability reporting:
[**Report a vulnerability**](https://github.com/agenticraptor/localproof/security/advisories/new).
This delivers the report privately to the maintainers.

Please include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal proof of concept is ideal).
- Affected version(s) and platform.

We aim to acknowledge reports within **72 hours** and to provide a remediation
timeline after triage. We will credit reporters in the release notes unless you
prefer to remain anonymous.

## What counts as a security bug

localproof's job is to make an honest claim about network egress. The bugs we
care most about are ones that would make that claim **wrong**:

- A way for a wrapped program to send data to the network that localproof
  records as `blocked`, or that does not appear in the receipt at all, while
  running in a mode that should have prevented or recorded it.
- A way to forge or alter a receipt so that `localproof verify` still reports it
  as valid (a signature or canonicalization bypass).
- An escape from `--isolate` (the Linux network namespace) that reaches the
  network.

If you find any of these, we want to hear about it.

## Threat model & honest limitations

Please read [docs/trust-model.md](docs/trust-model.md) for the full picture.
The short version:

- **`--isolate` (Linux) is the airtight mode.** The program runs in a network
  namespace with no route off the machine, so it physically cannot reach the
  internet. This is the basis of a strong "nothing was sent" claim.
- **The default proxy mode is cooperative.** It routes traffic via proxy
  environment variables and is excellent for *observing and naming* what a tool
  talks to, but a program that deliberately ignores those variables and opens
  raw sockets could bypass it. On macOS and Windows this is the strongest mode
  localproof ships; combine it with your OS sandbox for a hard guarantee, or run
  the tool on Linux with `--isolate`.
- **Receipts are tamper-evident, not tamper-proof.** A signature proves a
  receipt was produced by the holder of a given key and has not changed since.
  It does not, by itself, prove the signer ran localproof honestly — trust the
  key, then trust the receipt.

We would rather state these limits plainly than overclaim. Reports that help us
make the guarantees stronger, or the documentation more honest, are both welcome.
