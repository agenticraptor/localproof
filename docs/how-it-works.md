# How it works

localproof has three parts: a **capture proxy**, an optional **network-namespace
sandbox**, and a **signed receipt**.

```
                        ┌──────────────────────────────────────────┐
                        │  localproof run -- <command>              │
                        │                                           │
   sets HTTP_PROXY /    │   ┌───────────┐        ┌──────────────┐   │
   HTTPS_PROXY /        │   │  wrapped  │ TCP    │   capture    │   │
   ALL_PROXY  ─────────────►│  program  ├───────►│   proxy      │   │
                        │   └───────────┘        │ (loopback)   │   │
                        │                        └──────┬───────┘   │
                        │                               │           │
                        │           block?  ◄───────────┤  decide   │
                        │           observe? ───────────┤  per host │
                        │                               │           │
                        │                         ┌─────▼───────┐   │
                        │                         │   events    │   │
                        │                         └─────┬───────┘   │
                        │                               │           │
                        │              render live  ◄───┤           │
                        │              + sign  ─────────┴──► receipt.json
                        └──────────────────────────────────────────┘
```

## 1. The capture proxy

When you run `localproof run -- curl https://example.com`, localproof:

1. Binds a small proxy on `127.0.0.1` (an ephemeral port). It never listens on
   anything but loopback.
2. Launches your command with the standard proxy environment variables pointed
   at that proxy, and clears `NO_PROXY` so nothing is exempt:
   ```
   HTTP_PROXY=http://127.0.0.1:PORT   HTTPS_PROXY=http://127.0.0.1:PORT
   ALL_PROXY=socks5://127.0.0.1:PORT  NO_PROXY=
   ```
3. The proxy auto-detects the protocol on each connection (a SOCKS5 handshake
   begins with byte `0x05`; otherwise it's HTTP) and handles:
   - **HTTP** forward-proxy requests (absolute-form `GET http://host/…`),
   - **HTTP CONNECT** tunnels (how HTTPS is proxied), and
   - **SOCKS5** CONNECT.
4. For every connection it records an **event**: destination host and port,
   protocol, byte counts, and the action taken.

### Block vs. observe

- In **block mode** (the default), the proxy reads the intended destination,
  records the attempt as `blocked`, and refuses to forward — so no bytes ever
  leave the machine, but you still learn exactly *what the tool tried to reach*.
- In **observe mode**, the proxy dials the real destination, copies bytes in
  both directions, counts them, and records the attempt as `allowed`.
- `--allow host` forwards only the hosts you name, blocking the rest.

## 2. The network-namespace sandbox (Linux, `--isolate`)

Proxy environment variables are *cooperative*: a well-behaved program honors
them, but one that opens raw sockets could ignore them. `--isolate` closes that
gap on Linux.

With `--isolate`, localproof re-executes itself inside a new **user namespace**
and **network namespace** (`CLONE_NEWUSER | CLONE_NEWNET`, no root required when
unprivileged user namespaces are enabled). Inside that namespace:

1. There are no network interfaces except loopback, and **no route to the
   outside world** — a connection to any real address simply fails.
2. localproof brings up `lo`, starts the capture proxy there, points the program
   at it, and runs it.

The result: the proxy still names every destination a cooperating tool asks for,
and a tool that bypasses the proxy entirely *still* can't reach the network,
because the kernel gives it nowhere to go. That's what makes the "nothing was
sent" claim airtight on Linux.

## 3. The signed receipt

When the program exits, localproof assembles a **receipt** — the command, mode,
platform, timing, exit code, the full list of events, and a summary — and signs
it.

- The receipt **body** is encoded canonically (deterministic JSON) and hashed
  with SHA-256.
- That hash and the canonical body are signed with your **ed25519** key. The
  signature, the public key, and the hash are stored alongside the body.
- `localproof verify` recomputes the canonical bytes from the body, checks the
  hash, and verifies the signature. Change a single field and verification
  fails — the receipt is tamper-evident.

A key is generated on first use under your config directory (or set
`LOCALPROOF_KEY`). Share the **public** key so anyone can verify your receipts,
and add a [badge](usage.md#localproof-badge) to your README to advertise the
result.

See [trust-model.md](trust-model.md) for exactly what each mode proves — and
what it doesn't.
