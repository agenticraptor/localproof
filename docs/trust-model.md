# Trust model

localproof makes a claim about network egress. A trust tool is only worth using
if it is honest about exactly what it proves — so here is the full picture,
including the limits.

## The one-sentence version

> **`--isolate` on Linux gives an airtight "nothing was sent" guarantee. The
> default proxy mode gives an honest, cooperative one: it names and blocks what a
> tool tries to do, but a tool that deliberately ignores proxy settings could
> bypass it.**

## What each mode proves

### `--isolate` (Linux) — strong guarantee

The program runs in a network namespace with **no route off the machine**. It is
not "asked nicely" to stay local; it physically cannot reach the network,
whether it uses HTTP libraries, raw sockets, or anything else.

- ✅ Proves: no data reached the network during the run.
- ✅ Names the destinations a cooperating tool tried to reach (via the proxy).
- ⚠️ A tool that bypasses the proxy *and* fails silently won't have its specific
  destination named — but it still could not send anything.

This is the mode to use when you want the strong claim.

### Block mode (default, all platforms) — cooperative guarantee

The program is pointed at localproof's proxy via proxy environment variables.
Every connection it makes through those variables is recorded and blocked.

- ✅ Proves: nothing was sent **through the proxy**, and shows every destination
  the tool tried to reach.
- ✅ Excellent for the common case: the vast majority of tools (curl, wget, Go,
  Node, Python, Rust, package managers, …) honor proxy variables.
- ⚠️ Does **not** stop a program that deliberately ignores proxy variables and
  opens a raw socket to an IP address. Such traffic would neither be blocked nor
  recorded.

Block mode is the right tool for *transparency* ("show me, and stop, what this
thing reaches for") and for honest authors who want to demonstrate their tool's
behavior. For an adversarial guarantee, use `--isolate` on Linux, or combine
block mode with your operating system's sandbox (see below).

### Observe mode — measurement, not a guarantee

`--observe` forwards traffic and measures it. It makes no "stayed local" claim;
it answers "what does this talk to, and how much?"

## Per-platform summary

| Platform | Strongest mode | Guarantee |
|----------|----------------|-----------|
| Linux | `--isolate` | **Airtight** — kernel network namespace, no route out |
| macOS | block (proxy) | Cooperative — pair with `sandbox-exec` for a hard guarantee |
| Windows | block (proxy) | Cooperative — pair with WSA/Firewall rules for a hard guarantee |

Bringing airtight, OS-native isolation to macOS and Windows is on the roadmap
(see [CONTRIBUTING.md](../CONTRIBUTING.md)). Until then, the documentation does
not pretend the proxy alone is adversarial-proof on those platforms.

## What the signature proves (and doesn't)

A receipt is signed with an ed25519 key over a canonical encoding of its body.

- ✅ **Integrity:** if any field of the receipt changes, `localproof verify`
  fails. Receipts are tamper-evident.
- ✅ **Attribution:** the signature proves the receipt was produced by the holder
  of a specific private key. Pin it with `--pubkey` to require a known author.
- ⚠️ **Not proof of honest execution.** A signature does not, by itself, prove
  the signer actually ran localproof, or ran it in the mode the receipt claims.
  The trust chain is: *trust the key → trust the receipt.* For untrusted
  software, the meaningful workflow is to run localproof **yourself** and read
  the receipt you produced.

## How to get a hard guarantee anywhere

- **Linux:** `localproof run --isolate -- <command>`.
- **macOS:** run under a restrictive `sandbox-exec` profile, or in a VM/container
  with no network, then use localproof to name and record the attempts.
- **Any platform:** run inside a container with `--network none` (the attempts
  are recorded by localproof; the container guarantees isolation).

localproof is designed to compose with these, not to replace your kernel.

## Why we document the limits

Overclaiming would defeat the purpose. A privacy tool that quietly fails to stop
egress is worse than no tool, because it manufactures false confidence. We would
rather tell you precisely where the line is — and move it outward over time —
than draw it generously and be wrong.
