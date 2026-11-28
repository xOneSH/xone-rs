# Remote signer HTTP transport (#1165, #1166)

A producing node can sign votes, timeouts and seals through an external custody service instead of a local keystore.

```sh
xone --mine \
  --signer.remote https://signer.example:9000/v1/sign \
  --signer.address 0x… \
  --signer.timeout 2000 \
  --signer.retries 2 \
  --signer.tls-ca /d/ca.pem \
  --signer.tls-cert /d/client.pem \
  --signer.tls-key /d/client.key
```

Loopback `http://127.0.0.1` is still accepted without TLS. Any other `http://` host is refused unless `--signer.allow-http` is set (development only; the signing envelope then travels in the clear).

`--signer.remote` cannot be combined with `--keystore` or `--password`. `--signer.address` is required; the node recovers the signature and refuses a key that does not match.

## Envelope

`POST` the configured path (default `/v1/sign`) with `Content-Type: application/json`:

```json
{
  "version": 1,
  "algorithm": 1,
  "domain": "xone/vote-v2",
  "digest": "0x…",
  "fence": 1710000000000
}
```

`algorithm` `1` is secp256k1-keccak (the only active algorithm). `domain` is the ASCII tag from `xone_primitives::Domain` (`xone/seal-v2`, `xone/vote-v2`, `xone/timeout-v2`, …). `fence` is a monotonically increasing token for this holder; the service must refuse a token lower than one it has already seen.

A successful response is HTTP 200 and must echo `version`, `algorithm`, `domain` and `digest`, plus the 65-byte recoverable signature:

```json
{
  "version": 1,
  "algorithm": 1,
  "domain": "xone/vote-v2",
  "digest": "0x…",
  "signature": "0x…"
}
```

A stale fencing token is HTTP 409:

```json
{ "error": "stale_fence", "presented": 1, "current": 9 }
```

## Retries and uncertain outcomes

The client retries only a connect failure, or HTTP 429 or 503, up to `--signer.retries` extra attempts. A timeout or a dropped connection after the request has been written is treated as an uncertain signing outcome and is not retried: the service may already have consumed the fencing token.

## TLS (#1166)

Non-loopback remote signers must use `https://`. The client uses rustls (TLS 1.2 and 1.3 only) with the webpki roots, plus `--signer.tls-ca` when the custody service has a private CA. `--signer.tls-cert` and `--signer.tls-key` present a client certificate (mutual TLS). The key must be an unencrypted PEM with file mode 0600; encrypted PKCS#8 is refused in this build. If a password file is supplied with `--signer.tls-key-password`, its contents are never a flag, a config value, or a log line.

Invalid, expired, or untrusted server certificates are refused. Credentials in the URL (`https://user:pass@host`) are refused and are not logged. TLS certificate flags require an `https://` URL.

`--signer.allow-http` is a development-only override for plaintext HTTP to a non-loopback host.

## Account discovery (#1168)

Before production is enabled, the node issues `GET /v1/publicKeys` on the same host and port (same TLS, timeout and retry budget as signing; never a signing envelope). The body is a JSON array, or an object with a `keys` field, of at most 256 entries. An entry is a 20-byte address, a secp256k1 public key (33, 64 or 65 bytes), or an object `{ "algorithm": 1, "address": "0x…" }` / `{ "algorithm": 1, "publicKey": "0x…" }`. `algorithm` `1` is secp256k1-keccak; any other algorithm is refused.

`--signer.address` must appear exactly once in that list. Extra keys on the remote are ignored. A missing, duplicate, malformed or unsupported entry, or an oversized list, leaves production paused (`miner_start` is refused with "signer is not healthy") until the list is correct. The node rechecks the list with the health probe, at most every five seconds. Discoveries are not logged as signing payloads; errors name the address, not a key.

## Not in this item


## Health (#1167)

The node probes `GET /upcheck` on the same host and port as `--signer.remote`, with the same timeout, retry budget and TLS settings, and never sends a signing envelope. HTTP 200 means the custody service is reachable. A failure at start, or later, sets the producer as not ready (`miner_start` is refused with "signer is not healthy") and is logged. The probe is repeated at most every five seconds; production resumes on its own when `/upcheck` returns 200 again.
