# Remote signer HTTP transport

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

Loopback `http://127.0.0.1` is still accepted without TLS. Any other `http://` host is refused unless `--signer.allow-http` is set (development only; the signing envelope then travels in the clear). `--signer.allow-http` is refused on public mainnets (XDC chain id 50 and Ethereum chain id 1). It remains available on testnets (Apothem, Sepolia, Hoodi) and `--dev`.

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

## ML-DSA-65 role keys (PQ devnet)

On a chain spec with `pqDevnet`, in a `pq-devnet` build, the remote signer can also hold the three ML-DSA-65 role keys of the validator (seal, vote, timeout). The node then needs no PQ key file: run it with `--signer.remote` and without `--mine.pq-key`. At start the node reads `GET /v1/pqPublicKeys` on the signer host:

```json
[
  { "algorithm": 2, "domain": "xone/vote-v2", "publicKey": "0x…" },
  { "algorithm": 2, "domain": "xone/timeout-v2", "publicKey": "0x…" },
  { "algorithm": 2, "domain": "xone/seal-v2", "publicKey": "0x…" }
]
```

- HTTP 404 or an empty list: the signer holds no PQ keys and the node signs as before. The node logs a warning at start: it signs classical-only, and in an epoch whose role-key registry holds its key its votes and timeouts do not count.
- Three ML-DSA-65 keys (1,952 bytes each), one for each domain: the node signs the PQ half of each hybrid vote, timeout and seal through the signer.
- Anything else (a missing role, a wrong length, another algorithm, an unreachable signer) stops the start. A node whose signer should hold PQ keys never falls back to classical-only signing in silence.
- Nothing is read on chain ids 50 and 51 or on a chain spec without `pqDevnet`. This node-side check is the guard: the `--chainid` of `xone pq signer` is what the operator types, and the signer does not check it against the node.

For the PQ half the node posts the same envelope with `algorithm` `2` and one more field, `message`: the hybrid message `M'` (`docs/pq/qc-format.md`), because ML-DSA-65 signs `M'` itself. `digest` is `keccak256(message)`, the same digest the ECDSA half signs.

```json
{
  "version": 1,
  "algorithm": 2,
  "domain": "xone/vote-v2",
  "digest": "0x…",
  "fence": 1710000000000,
  "message": "0x…"
}
```

Rules on both ends:

- `domain` is `xone/vote-v2`, `xone/timeout-v2` or `xone/seal-v2`. Any other domain is HTTP 403.
- `message` is at most 1,024 bytes and starts with the hybrid prefix of that domain for secp256k1 and ML-DSA-65, so a request of one domain cannot carry the bytes of another. A bad message, a digest of other bytes, an ML-DSA-65 request without a message and a secp256k1 request with one are HTTP 400 `bad_message`.
- The fence is the same one as for the ECDSA key: the service ratchets one token per validator. A holder with a stale fence gets neither half (HTTP 409).
- The answer echoes `version`, `algorithm` `2`, `domain` and `digest`, and carries the 3,309-byte signature. The node checks the signature against the public key it read at start and refuses any other answer.

The safety record stays in the node and is the only gate to a signature: the node writes the intent before it asks for either half. A signer that restarts in the middle of a vote, a timeout or a seal cannot make the node sign a round twice. The retry asks for the same intent, and ECDSA and ML-DSA-65 both sign it deterministically, so the bytes are the same.

### Reference signer for a PQ devnet

`xone pq signer` (a `pq-devnet` build) is one process that holds the ECDSA key and the three role keys and serves them on a Unix socket:

```sh
install -d -m 0700 /run/xone-signer
xone pq signer \
  --keystore /d/validator.json --password /d/pw.txt \
  --pq.keyfile /d/pq/0xaa-seal.json \
  --socket /run/xone-signer/s.sock --state-dir /d/signer-state \
  --chainid 551 --init-fence        # --init-fence on the first start only
# node, same host and same user:
xone --mine --signer.remote unix:/run/xone-signer/s.sock --signer.address 0x… …
```

It refuses chain ids 1, 50 and 51, because it holds software keys. The backup and restore drill for the three role keys is in [`keys.md`](keys.md#pq-role-keys-backup-and-restore-drill-devnet).

## Retries and uncertain outcomes

The client retries only a connect failure, or HTTP 429 or 503, up to `--signer.retries` extra attempts. A timeout or a dropped connection after the request has been written is treated as an uncertain signing outcome and is not retried: the service may already have consumed the fencing token.

## TLS

Non-loopback remote signers must use `https://`. The client uses rustls (TLS 1.3 preferred, TLS 1.2 kept; the hybrid `X25519MLKEM768` group is offered first and the classical groups stay, so a signer without it still connects). `--signer.tls.policy tls13` drops TLS 1.2; `--signer.tls.policy pq-only` offers only TLS 1.3 with `X25519MLKEM768` and refuses a signer without it at the handshake ([`rpc-tls.md`](rpc-tls.md)). The negotiated group is logged at debug, and once at warn when a session used a classical group. With no `--signer.tls-ca`, the public webpki roots are trusted. When `--signer.tls-ca` is set, only the certificates in that file are trusted; a server certificate that chains to a different CA, including a public CA, is refused. `--signer.tls-cert` and `--signer.tls-key` present a client certificate (mutual TLS). The key must be an unencrypted PEM with file mode 0600; encrypted PKCS#8 is refused in this build. If a password file is supplied with `--signer.tls-key-password`, its contents are never a flag, a config value, or a log line.

`--signer.token-file` sends a bearer token (first line of a 0600 file, at least 32 bytes) as `Authorization: Bearer` on every request, over any scheme. `--signer.remote unix:/abs/path` connects to a local Unix socket instead of TCP; TLS flags do not apply to it.

Invalid, expired, or untrusted server certificates are refused. Credentials in the URL (`https://user:pass@host`) are refused and are not logged. TLS certificate flags require an `https://` URL.

`--signer.allow-http` is a development-only override for plaintext HTTP to a non-loopback host. The node refuses it on XDC mainnet and Ethereum mainnet.

## Account discovery

Before production is enabled, the node issues `GET /v1/publicKeys` on the same host and port (same TLS, timeout and retry budget as signing; never a signing envelope). The body is a JSON array, or an object with a `keys` field, of at most 256 entries. An entry is a 20-byte address, a secp256k1 public key (33, 64 or 65 bytes), or an object `{ "algorithm": 1, "address": "0x…" }` / `{ "algorithm": 1, "publicKey": "0x…" }`. `algorithm` `1` is secp256k1-keccak; any other algorithm is refused.

`--signer.address` must appear exactly once in that list. Extra keys on the remote are ignored. A missing, duplicate, malformed or unsupported entry, or an oversized list, leaves production paused (`miner_start` is refused with "signer is not healthy") until the list is correct. The node rechecks the list with the health probe, at most every five seconds. Discoveries are not logged as signing payloads; errors name the address, not a key.

## Run the reference custody service

> **Warning:** xone-custody is a reference/test implementation, not supported for production keys. Authentication is the only control: it accepts callers on a 0600 Unix socket by default, with a bearer token on loopback TCP, or with a client certificate under mutual TLS, and anyone who can reach that socket or holds that token or certificate can get any digest signed, including any transaction (the domain is not part of what is signed). It keeps no anti-equivocation record and has not had an external review.

`xone-custody` (crate `xone-signer`; the binary is built only with feature `pkcs11`, off by default) answers `/upcheck`, `/v1/publicKeys` and `/v1/sign` for one key held by label in a PKCS#11 HSM:

```sh
cargo build -p xone-signer --features pkcs11 --bin xone-custody
install -d -m 0700 /var/lib/xone-custody
xone-custody --state-dir /var/lib/xone-custody \
  --pkcs11.module /usr/lib/softhsm/libsofthsm2.so --pkcs11.slot 0 \
  --pkcs11.label masternode --pkcs11.pin-file /etc/xone/hsm.pin --address 0x…
# node, same host and same user:
xone --mine --signer.remote unix:/var/lib/xone-custody/custody.sock --signer.address 0x…
```

Callers are authenticated:

- By default the service listens on `unix:<state-dir>/custody.sock`. The socket is created mode 0600, and the directory that holds it must be owned by the service user and closed to group and others (0700); the service refuses to start otherwise, and refuses to replace a file at that path that is not a socket. Only the service user (and root) can connect. The node reaches it with `--signer.remote unix:/abs/path`, so the node and the service run as the same user.
- A plain TCP `--listen 127.0.0.1:9000` (loopback only) needs `--auth-token-file FILE`. The file must be mode 0600; its first line is the token, at least 32 printable bytes (for example `openssl rand -hex 32`). Every request except `/upcheck` must carry `Authorization: Bearer <token>`, compared in constant time; anything else gets HTTP 401. The node sends the token from `--signer.token-file`, which has the same file rules. The token is never a flag, a config value, or a log line. A token can also be required on the Unix socket or under mutual TLS.
- Mutual TLS (below) authenticates by client certificate and may listen on any address.

The service signs only domains sent by a producing node. The allowed domains are `xone/seal-v1`, `xone/validator-v1`, `xone/seal-v2`, `xone/vote-v2`, `xone/timeout-v2` and `xone/sign-tx`. Transaction (`xone/tx-*`), EIP-7702 authorization and p2p (`xone/rlpx`, `xone/discv4`, `xone/enr-v4`) domains get HTTP 403 `domain_not_allowed`. The domain is a label, not part of what the HSM signs: the signature must verify over the digest the node computed, and the service cannot see what that digest is. So any allowed domain signs any digest, and `xone/sign-tx` is itself a transaction domain. Authentication is the control: anyone who can connect to the socket, or who holds the token or a client certificate, can get any transaction or consensus message signed with the key. The domain check only refuses requests a producing node never makes.

A fence more than 10 minutes ahead of the service clock gets HTTP 400 `fence_too_far_ahead` and is not stored (the node's fence is its wall-clock milliseconds at start), so one request cannot lock later holders out. If the fence file already holds a value that far ahead, the service refuses to start and names the file: check the clock, or stop every node using the key and reset the file. The state directory must hold the key's fence file (`fence-<address>`, mode 0600, written through a fresh 0600 temp file). A missing file is refused at start, because a lost state directory would restart at fence 0 and let an old node sign again: pass `--init-fence` on the first start of a key only (it writes fence 0 and logs it), and restore the directory after a loss.

The PIN file must be mode 0600, and the PIN is held only in zeroizing memory. `--pkcs11.module` must be an absolute path to a regular file owned by root or the service user, not group- or world-writable, in a directory with the same rules. If the HSM session is lost (token reset, session closed, user logged out), the next signing request opens a new session, logs in again, and retries once; the failure and the re-login are logged without the PIN. The HSM signs the digest with `CKM_ECDSA`; the service makes `s` low, finds `v` by recovery and refuses a signature that does not recover to the HSM key address. The highest fence token is written and fsynced (file and directory) before the key is used, and a lower token gets HTTP 409.

At most 32 connections are served at once; one more is answered HTTP 503 and closed (the node retries a 503; under TLS it is closed without an answer, and the log says so). Each request must arrive in full within 5 seconds, the TLS handshake included, and within 16 KiB; an oversized or malformed `Content-Length` or a chunked body is refused without reading it. An accept error (for example running out of file descriptors) is logged and retried with backoff; it does not stop the service. The service logs to stderr, one text line per event at `info` and above (accept errors, the connection cap, HSM re-logins, the plain-HTTP warning of a TCP listener, a warning naming a non-loopback mutual TLS address, a failed TLS handshake with its TLS error, at most once every 5 minutes); no digest, key, PIN or token is logged.

The service cannot see the height or round, so the signing safety record stays in the node: the same fence with two different digests is signed twice.

Mutual TLS: add `--tls-cert server.pem --tls-key server.key --tls-client-ca client-ca.pem` (all three together; the key must be mode 0600). The listener then speaks TLS 1.2/1.3 (`--tls-policy mlkem1024` serves 1.3 with `MLKEM1024` only; `--tls-policy tls13` serves 1.3 only; `--tls-policy pq-only` serves 1.3 with `X25519MLKEM768` only and refuses a caller without it) and refuses any caller without a certificate chaining to the client CA. Only with these flags may `--listen` be a non-loopback address; without them it must be loopback and needs `--auth-token-file`. A client certificate is the authentication here (a token is optional), and anyone holding one can get any digest signed. The node presents its certificate with `--signer.tls-cert` / `--signer.tls-key` and trusts the service certificate with `--signer.tls-ca`, as in the TLS section above.

AWS KMS (build with `--features pkcs11,aws-kms`, off by default; no AWS SDK): an `ECC_SECG_P256K1` key, `SIGN_VERIFY`. The service signs requests with SigV4 itself and calls `GetPublicKey` at start and `Sign` (`MessageType=DIGEST`, `ECDSA_SHA_256`) per request:

```sh
AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… [AWS_SESSION_TOKEN=…] \
xone-custody --state-dir /var/lib/xone-custody \
  --aws-kms.key-id alias/masternode --aws-kms.region eu-west-1
```

`--aws-kms.credentials-file FILE` (mode 0600, `NAME=value` lines) replaces the environment variables. `--aws-kms.endpoint URL` overrides `https://kms.<region>.amazonaws.com` (a VPC endpoint; `http://` only to loopback). Credentials are never logged. The IAM policy needs only `kms:GetPublicKey` and `kms:Sign` on the key.

Google Cloud KMS (build with `--features pkcs11,gcp-kms`, off by default; no Google SDK, no new crypto dependency): a key version with algorithm `EC_SIGN_SECP256K1_SHA256` (purpose `ASYMMETRIC_SIGN`). The service reads `.../publicKey` (PEM) at start and calls `:asymmetricSign` with the SHA-256 digest per request:

```sh
GOOGLE_OAUTH_ACCESS_TOKEN=… \
xone-custody --state-dir /var/lib/xone-custody \
  --gcp-kms.key-version projects/P/locations/global/keyRings/R/cryptoKeys/K/cryptoKeyVersions/1
```

The service authenticates to Google Cloud with an OAuth2 access token, so it signs no JWT. Order: `--gcp-kms.token-file FILE` (mode 0600, re-read on every call, so a refresher can rewrite it), else `GOOGLE_OAUTH_ACCESS_TOKEN`, else the GCE metadata server (`GCE_METADATA_HOST`, default `metadata.google.internal`; the token is cached and fetched again 60 s before it expires). A static token or file must be renewed by the operator; on GCE use the metadata server. `--gcp-kms.endpoint URL` overrides `https://cloudkms.googleapis.com` (`http://` only to loopback). The token is never logged. The service account needs only `cloudkms.cryptoKeyVersions.viewPublicKey` and `cloudkms.cryptoKeyVersions.useToSign` (role `roles/cloudkms.signerVerifier`).

Every key backend (PKCS#11, AWS KMS, Google Cloud KMS, software key) sits behind the same listener: the caller authentication, the 32-connection cap, the 5-second request deadline and the domain and fence checks above apply to all of them. The cloud credentials only let the service reach its KMS; they do not authenticate callers.

Software key (tests and development, any build of the binary): `--software-key-file FILE --chain-id N` instead of the `--pkcs11.*` flags. FILE holds one hex secp256k1 key, mode 0600. The service prints a warning and refuses chain ids 50 and 1.

## Not in this item

## Health

The node probes `GET /upcheck` on the same host and port as `--signer.remote`, with the same timeout, retry budget and TLS settings, and never sends a signing envelope. HTTP 200 means the custody service is reachable. A failure at start, or later, sets the producer as not ready (`miner_start` is refused with "signer is not healthy") and is logged. The probe is repeated at most every five seconds; production resumes on its own when `/upcheck` returns 200 again.
