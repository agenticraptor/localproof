# Receipt schema

A localproof receipt is a JSON document with two top-level fields: `body` (the
facts being attested) and `signature` (a detached signature over the body).
The current schema is `localproof/receipt@1`.

## Example

A run that tried to phone home and was blocked:

```json
{
  "body": {
    "schema": "localproof/receipt@1",
    "tool": "localproof",
    "version": "v0.1.0",
    "platform": "linux/amd64",
    "command": ["curl", "-sS", "https://example.com"],
    "mode": "block",
    "enforcement": "proxy-env",
    "started_at": "2026-06-16T21:07:00.493Z",
    "finished_at": "2026-06-16T21:07:00.509Z",
    "duration_ms": 15,
    "exit_code": 56,
    "events": [
      {
        "seq": 1,
        "offset_ms": 14,
        "protocol": "https",
        "host": "example.com",
        "port": 443,
        "action": "blocked",
        "bytes_out": 0,
        "bytes_in": 0,
        "detail": "CONNECT example.com:443"
      }
    ],
    "summary": {
      "attempts": 1,
      "blocked": 1,
      "allowed": 0,
      "failed": 0,
      "bytes_out": 0,
      "bytes_in": 0,
      "distinct_hosts": ["example.com"]
    }
  },
  "signature": {
    "algorithm": "ed25519",
    "public_key": "5Koxxlfnwh23RRqR8sijwPJ2sf5DIOREDozy5rgxRfM=",
    "hash": "5bb2b789dd7970350f6f01fdd8949d96695b999d501860b6f09bf3a179274718",
    "signature": "9P6zTa/unz8GnqXmDyDbYwHjiAB2EOhpIiX5oYy78bjAmtC5L0eQidXPRO690vDuXHr3DWkMl4goMTCDrSzbCA=="
  }
}
```

## `body` fields

| Field | Type | Description |
|-------|------|-------------|
| `schema` | string | Schema identifier, e.g. `localproof/receipt@1` |
| `tool` | string | Always `localproof` |
| `version` | string | localproof version that produced the receipt |
| `platform` | string | `GOOS/GOARCH`, e.g. `linux/amd64` |
| `command` | string[] | The wrapped command and its arguments |
| `mode` | string | `block` or `observe` |
| `enforcement` | string | `proxy-env` (cooperative) or `linux-netns` (airtight) |
| `allowlist` | string[] | Hosts permitted via `--allow` (omitted if empty) |
| `started_at` / `finished_at` | RFC 3339 | Run start and end (UTC) |
| `duration_ms` | number | Wall-clock duration in milliseconds |
| `exit_code` | number | The wrapped program's exit code |
| `events` | Event[] | Every connection attempt, in observation order |
| `summary` | Summary | Aggregated counts (see below) |

### Event

| Field | Type | Description |
|-------|------|-------------|
| `seq` | number | 1-based order of observation |
| `offset_ms` | number | Milliseconds after the run started |
| `protocol` | string | `http`, `https`, or `socks5` |
| `host` | string | Destination host the program requested |
| `port` | number | Destination port |
| `action` | string | `blocked`, `allowed`, or `failed` |
| `bytes_out` / `bytes_in` | number | Bytes proxied to / from the destination |
| `detail` | string | Request line or block reason (optional) |

### Summary

| Field | Type | Description |
|-------|------|-------------|
| `attempts` | number | Total connection attempts |
| `blocked` / `allowed` / `failed` | number | Attempts by action |
| `bytes_out` / `bytes_in` | number | Total bytes proxied |
| `distinct_hosts` | string[] | Sorted, de-duplicated host list |

## `signature` fields

| Field | Type | Description |
|-------|------|-------------|
| `algorithm` | string | Always `ed25519` |
| `public_key` | string | Base64 (standard) ed25519 public key |
| `hash` | string | Hex SHA-256 of the canonical body encoding |
| `signature` | string | Base64 signature over the canonical body |

The signature block contains only values derived from the signed body. There is
no separate "signed at" field, because anything outside the signed body would be
mutable without invalidating the signature; use the signed `body.finished_at`
for run timing.

## Canonicalization

The signed bytes are the **compact** JSON encoding of `body` (Go's
`encoding/json` with struct fields in declaration order — no maps, so the output
is deterministic). Verification recomputes those bytes from `body`, checks the
SHA-256 against `signature.hash`, then verifies the ed25519 signature. The
pretty-printed receipt on disk is for humans; only the canonical encoding is
signed, so reformatting the file does not affect verification as long as the
field values are unchanged.

## Verifying programmatically

You don't need localproof to verify a receipt — any ed25519 implementation can:

1. Take `body`, re-encode it as compact JSON with the fields in the documented
   order.
2. Check `sha256(canonical) == signature.hash`.
3. Verify `signature.signature` against the canonical bytes using
   `signature.public_key`.

Or just run `localproof verify receipt.json`.
