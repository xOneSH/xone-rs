# QNet 5051 public RPC: path, TLS, certificates and node flags

This page says what the two public JSON-RPC URLs of XDC QNet (chain 5051, a devnet) run, leg by leg.
It says what is hybrid post-quantum, what is classical and what nobody outside can see.
Every value below was measured from outside on 10 Dec 2026 (IST) with OpenSSL 3.5.10, or read
(read-only) from the proxy and node configuration on the RPC host. It makes no mainnet claim and no
claim about quantum resistance.

## Summary

| Property | `5051.xone.sh` | `5051.qcrpc.xone.sh` |
|---|---|---|
| Edge | Cloudflare (`server: cloudflare`) | Caddy on the RPC host (`server: Caddy`) |
| Key exchange when the client offers `X25519MLKEM768` | `X25519MLKEM768` (hybrid) | `X25519MLKEM768` (hybrid) |
| TLS 1.3 client that offers only `X25519` or only `secp256r1` | accepted (classical) | accepted (classical) |
| TLS 1.2 client | refused (`protocol version` alert) | accepted, `ECDHE-ECDSA-AES128-GCM-SHA256` (classical) |
| Server certificate | ECDSA P-256, Google Trust Services WE1 | ECDSA P-256, Let's Encrypt YE1 |
| Certificate signature (server authentication) | classical | classical |
| Backend node | `xone-pq-devnet-5051-rpc0` | `xone-pq-devnet-5051-rpc0` (the same node) |

So: the session key is hybrid when the client asks for it. The server is always proven with a
classical ECDSA signature. A client that does not ask for the hybrid group gets a classical session.
The two URLs are two names for one node.

## The path, leg by leg

```mermaid
flowchart LR
  W1[client] -- "TLS 1.3, hybrid if offered, classical cert" --> CF[Cloudflare edge]
  CF -- "TLS to origin: group not observed" --> NG
  W2[client] -- "TLS 1.2 or 1.3, hybrid if offered, classical cert" --> NG[nginx stream, SNI passthrough, :443]
  NG -- "loopback, PROXY protocol, TLS bytes passed through" --> CA[Caddy, 127.0.0.1]
  CA -- "plain HTTP on loopback" --> N[rpc0 node, eth/net/web3 only]
```

| Leg | Key exchange | Authentication | How it is known |
|---|---|---|---|
| Client to Cloudflare (`5051.xone.sh`) | `X25519MLKEM768` if the client offers it, otherwise classical | ECDSA P-256 certificate | measured (`openssl s_client`, commands below) |
| Cloudflare to origin (`5051.xone.sh`) | not observed | Caddy internal-CA certificate, ECDSA | the origin offers `x25519mlkem768 x25519 secp256r1` in that order (config read). The group Cloudflare picks is not logged and not measured. |
| Client to Caddy (`5051.qcrpc.xone.sh`) | `X25519MLKEM768` if offered; TLS 1.2 and classical TLS 1.3 also accepted | ECDSA P-256 Let's Encrypt certificate | measured |
| nginx stream to Caddy | none of its own: nginx reads the SNI and passes the TLS bytes through over loopback | none | config read |
| Caddy to node | none: plain HTTP on loopback | none | config read |

The node itself has native TLS with a `pq-only` policy ([`rpc-tls.md`](rpc-tls.md)). QNet's public
RPC does not use it: TLS on these URLs is a proxy setting, not a node feature.

Actions for the legs that are not measured or not strict:

1. Cloudflare to origin: measure it (for example log the negotiated group on the origin, or test with
   a Cloudflare origin rule that allows only the hybrid group), or keep the "not observed" label.
2. TLS 1.2 on `5051.qcrpc.xone.sh`: set `protocols tls1.3` on that site (proposal below).
3. A strict hostname that refuses classical key exchange: add a new name with only
   `x25519mlkem768` (proposal below). The existing names keep their fallback for wallets on older
   TLS libraries.
4. Two independent backends: point one name at a second node, or list only one URL.

## Check it yourself

OpenSSL 3.5 or later is needed for the hybrid group.

```sh
H=5051.qcrpc.xone.sh   # or 5051.xone.sh
echo | openssl s_client -connect $H:443 -servername $H -tls1_3 -groups X25519MLKEM768 2>&1 | grep -E 'Negotiated TLS1.3 group|Peer signature type'
echo | openssl s_client -connect $H:443 -servername $H -tls1_3 -groups X25519 2>&1 | grep -E 'Protocol|Cipher is'
echo | openssl s_client -connect $H:443 -servername $H -tls1_2 2>&1 | grep -E 'alert|Cipher is'
for h in 5051.xone.sh 5051.qcrpc.xone.sh; do
  curl -s -X POST https://$h -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}'; echo
done
```

Results on 10 Dec 2026 16:12 IST:

- both hosts: `Negotiated TLS1.3 group: X25519MLKEM768`, `Peer signature type: ecdsa_secp256r1_sha256`;
- both hosts: a TLS 1.3 handshake with only `X25519` (or only `secp256r1`) completes;
- `5051.xone.sh`: `tlsv1 alert protocol version` for TLS 1.2;
- `5051.qcrpc.xone.sh`: `New, TLSv1.2, Cipher is ECDHE-ECDSA-AES128-GCM-SHA256`;
- both hosts: `xone/xone-pq-devnet-5051-rpc0/v0.2.17-...`.

## Pin the server key

The certificates are classical. A client that wants more than the Web PKI can pin the server's
public key (SPKI SHA-256, base64). Read the current value:

```sh
H=5051.qcrpc.xone.sh
echo | openssl s_client -connect $H:443 -servername $H 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64
```

Use it with curl:

```sh
curl --pinnedpubkey 'sha256//<value>' -X POST https://$H -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
```

Values on 10 Dec 2026: `5051.qcrpc.xone.sh` `NdC+TIxCGlb0spXf0Xbhqc5dsUtoHg08eeQK3OhUi9A=`,
`5051.xone.sh` `topyrr4IDQbI4fUU9QWsTfVqYZ5y5ZrY2Yv678qxOUA=`.

Limits: a pin breaks when the key changes. Caddy makes a new key at each Let's Encrypt renewal by
default (about every 60 days), and Cloudflare rotates its edge certificates without notice. Re-read
the value before each use, or pin only for a short test. A pin checks the key; the key is still
ECDSA, so a pin does not make server authentication post-quantum.

## Node flags of the RPC node

The public RPC node (`xone-pq-devnet-5051-rpc0`) was started with, read on 10 Dec 2026 (secrets left out):

```text
xone-rlpxpq --config <rpc0>/run.toml --nat extip:127.0.0.1 --maxpeers 8 --ipcdisable --rlpx.pq on
```

The four project validators on the same host run `--rlpx.pq strict`.

`on` means: always offer the hybrid RLPx handshake (BEP-708 v5), and accept a classical (v4) peer.
The `--network qnet` help text says QNet defaults to `strict` and refuses weaker modes. Both
statements are true: that rule belongs to the built-in `--network qnet` profile, and these nodes
start from a custom genesis and chain spec file (`override_genesis`, `chainspec` in `run.toml`),
so the built-in rule does not apply to them.

Why rpc0 runs `on` is not written anywhere else. On 9 Dec 2026 (22:31 IST) the four validators
peered only with each other and with rpc0 (static peers, no discovery), so the nodes of the other
QNet clients reach the validators through rpc0. Whether each of those clients speaks the v5
handshake was not checked. If one does not, moving rpc0 to `strict` cuts that client off. Until the
owner decides, record it as an exception: the RPC node accepts classical P2P links; the validators do
not.
