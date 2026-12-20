# Native TLS on the RPC listeners

`xone` can serve HTTP and WebSocket JSON-RPC over TLS itself, without a reverse proxy. This page covers the certificate, the TLS versions and key exchange groups the listeners accept, the two strict modes, and how to check a listener from outside.

## Turn it on

```sh
xone --http --http.addr 0.0.0.0 \
  --http.tls.cert /etc/xone/rpc.crt --http.tls.key /etc/xone/rpc.key
```

- `--ws.tls.cert` and `--ws.tls.key` do the same for the WebSocket listener. When HTTP and WebSocket share one port, the HTTP pair is used.
- `--http.tls.clientca` and `--ws.tls.clientca` require a client certificate issued by that CA (mutual TLS).
- An unreadable or invalid certificate or key stops the start. The error names the file and never prints its contents. A key file readable by group or others is logged as a warning; use mode 0600.

## What the listener negotiates

The TLS stack is rustls with the aws-lc-rs provider and the `prefer-post-quantum` feature (pins in [`docs/pq/keystore.md`](../pq/keystore.md) section 3).

| | `compatible` (default) | `tls13` | `pq-only` | `mlkem1024` |
|---|---|---|---|---|
| TLS versions | 1.3 (preferred), 1.2 | 1.3 | 1.3 | 1.3 |
| Key exchange groups, in order | `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | same | `X25519MLKEM768` only | `MLKEM1024` only |
| OpenSSL 3.5+, recent browsers and Go 1.24+ clients | `X25519MLKEM768` | `X25519MLKEM768` | `X25519MLKEM768` | `MLKEM1024` if offered |
| A TLS 1.3 client without the hybrid group | `X25519` (or the curve it asks for) | `X25519` | refused (`handshake_failure`) | `MLKEM1024` if offered |
| A TLS 1.2-only client | TLS 1.2 with `X25519` | refused (`protocol_version`) | refused (`protocol_version`) | refused (`protocol_version`) |

`X25519MLKEM768` combines X25519 with ML-KEM-768 (FIPS 203). The session key stays secret if either part holds. It changes the key exchange only: it does not change the certificate or its signature (classical by default; the library also accepts ML-DSA certificates, see [Certificate](#certificate)), and nothing here changes a chain, consensus or p2p rule. The p2p transport (RLPx) is a separate protocol; its handshake is unchanged (see `docs/pq/hybrid-kem.md`).

Scope: the crypto provider is the non-FIPS aws-lc-rs build. The node claims no cryptographic module validation (FIPS 140-3 or other) for this TLS path; see [`docs/pq/standards.md`](../pq/standards.md) section 7.

The default keeps TLS 1.2 so existing wallets, explorers, monitoring and scripts on older TLS libraries keep working. Use the strict modes only when you control every client:

- `--rpc.tls.policy tls13` drops TLS 1.2. Every maintained TLS library supports 1.3.
- `--rpc.tls.policy pq-only` also drops every classical group. Only clients with `X25519MLKEM768` connect: OpenSSL 3.5 or later, curl built on it, Go 1.24 or later, rustls 0.23.27 or later with the aws-lc-rs provider, current Chrome, Firefox and Safari. OpenSSL 3.0 to 3.4, LibreSSL and older Node.js and Java runtimes are refused at the handshake.

`pq-only` and `mlkem1024` also offer one cipher suite, `TLS13_AES_256_GCM_SHA384`, so the session cipher is not weaker than the ML-KEM category and ChaCha20-Poly1305 is not offered. A TLS 1.3 client that offers only another suite is refused at the handshake. The default and `--rpc.tls.policy tls13` keep the full suite list.

Set `--rpc.tls.policy` once for both HTTP and WebSocket listeners. The equivalent TOML setting is `rpc_tls_policy = "tls13"`, with the same four choices.

## Sunset rule for classical-only sessions

The default policy accepts classical-only sessions (TLS 1.2, and `X25519`, `secp256r1` or `secp384r1` without the hybrid group). This section says when that stops.

Measure. `xone_tls_sessions_total{endpoint,version,group}` counts completed sessions per endpoint kind, TLS version (`1.3`, `1.2`, `other`) and key exchange group class (`X25519MLKEM768`, `MLKEM1024`, `classical`, `unknown`) since process start. Read it as a rate over the window below, summed over every node you run. The counter only counts; no default changes by itself. `xone` exports only the endpoint kinds that run inside the node process. The `xone-custody` binary has no metrics export, so its `custody listener` and `kms client` sessions are not on any scrape. Before you apply step b to the custody listener, check its clients in another way (for example, your own client inventory). `xone_tls_refusals_total{endpoint}` counts the handshakes a listener refused, so a step that locks a client out shows as a rise there ([pq-monitoring.md](pq-monitoring.md)).

| Step | Change of default | Criterion, over the whole window and every node | Window |
|---|---|---|---|
| a | `Tls13` for every endpoint (TLS 1.2 dropped) | no session with `version="1.2"` | 30 days |
| b | `PqOnly` for the remote-signer client and the custody listener | no session with `group="classical"` on `remote signer` | 30 days |
| c | `PqOnly` for the RPC listeners and the other clients | no session with `group="classical"` on any endpoint kind | 90 days |

Each step also needs the owner's written yes and a release note. The sunset rule sets criteria, not dates. NIST IR 8547 Table 4 (see [`docs/pq/standards.md`](../pq/standards.md) section 6) deprecates classical key establishment after 2030 and disallows it after 2035; those are NIST dates for NIST standards and not a deadline for this rule. An operator who controls every client can apply a step earlier with the flags above.

## Certificate

The key type is your choice: whatever the PEM files hold is served. ECDSA P-384, ECDSA P-256, RSA (2048 bits or more) and Ed25519 all work, in PKCS#8, SEC1 (`EC PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`) form. `xone` never generates a certificate.

ML-DSA certificates (RFC 9881) are accepted by the library, lab-tested and not supported. The TLS library the node is built with (`rustls` 0.23.46, aws-lc-rs) also loads ML-DSA-65 and ML-DSA-87 certificates and keys, and the node does not restrict the certificate algorithm. A lab test ran the custody listener and the remote-signer client with an ML-DSA-65 and an ML-DSA-87 chain, under `compatible` and `pq-only`, with a foreign-CA client refused; the leaf certificates were 5.6 KB (ML-DSA-65) and 7.5 KB (ML-DSA-87). The RPC listeners and other clients are not tested with them, there is no runbook for an ML-DSA CA, and this project runs no CA. Do not use ML-DSA certificates in production on the strength of this note. Details, the decision draft and the switch-over checklist: [`docs/pq/keystore.md`](../pq/keystore.md) section 3.

For a new certificate, ECDSA P-384 with SHA-384 is a good default:

```sh
openssl req -x509 -sha384 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
  -keyout rpc.key -out rpc.crt -days 365 \
  -subj /CN=rpc.example.org -addext "subjectAltName=DNS:rpc.example.org"
chmod 600 rpc.key
```

For a public endpoint, get the certificate from your CA (for example an ACME client) and ask for an ECDSA P-384 key.

One TLS 1.2 detail: a TLS 1.2 client checks that an ECDSA certificate's curve is in its own `supported_groups` list. A client that lists only `X25519` (`openssl s_client -tls1_2 -groups X25519`, `curl --tlsv1.2 --tls-max 1.2 --curves x25519`) refuses a P-384 or P-256 certificate with `wrong curve`. Default client settings list P-256 and P-384 and are not affected; TLS 1.3 does not have this rule. If you must serve such a TLS 1.2 client, use an RSA certificate.

## Check a listener

With OpenSSL 3.5 or later:

```sh
openssl s_client -connect rpc.example.org:8545 -groups X25519MLKEM768 -tls1_3 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Protocol'
# Negotiated TLS1.3 group: X25519MLKEM768
openssl s_client -connect rpc.example.org:8545 -groups X25519 </dev/null 2>&1 | grep -E 'Temp Key|Protocol'
# Peer Temp Key: X25519, 253 bits   (refused with --rpc.tls.policy pq-only)
openssl s_client -connect rpc.example.org:8545 -tls1_2 </dev/null 2>&1 | grep -E 'Temp Key|Protocol'
# Protocol: TLSv1.2   (refused with --rpc.tls.policy tls13 or --rpc.tls.policy pq-only)
```

## Outbound TLS

The node's TLS clients use the same provider: the remote signer (`--signer.remote https://`), every client built on `observe::wire` (ethstats `wss://`, the heartbeat, OTLP export, `--rpc.historical`, snapshot fetch and checkpoint providers), and `xone verify-stateless` and `verify-proofs` (`xone-rpc-client`). They offer `X25519MLKEM768` first, keep `X25519`, `secp256r1` and `secp384r1`, and speak TLS 1.3 and 1.2. The strict flags above do not change them, so a classical-only signer or stats server still connects.

### Strict modes outside the RPC listeners

The remote-signer client and custody listener accept the same four policy names. The default everywhere is the compatible policy above, so a peer without `X25519MLKEM768` still connects and silently gets `X25519` or P-256; set a strict mode only when you control both ends.

| Endpoint | Flag |
|---|---|
| Remote-signer client (`--signer.remote https://`) | `--signer.tls.policy` |
| Custody listener (`xone-custody`) | `--tls-policy` (with the three `--tls-*` files) |
| KMS clients of the custody backends (AWS, GCP) | none (compatible) |
| `xone-rpc-client` library | `Client::with_tls_policy(Policy::PqOnly)` |
| ethstats, OTLP, push and the other `observe::wire` clients | none (compatible) |

`--signer.tls.policy pq-only` and `--tls-policy pq-only` imply TLS 1.3 like `--rpc.tls.policy pq-only`. A signer or custody listener without the hybrid group is then refused at the handshake and the node does not sign, instead of signing over a classical session; check the signer side supports `X25519MLKEM768` first. In a config file: `signer_tls_policy = "pq-only"` under `[mining]`.

The `mlkem1024` policy selects the `MLKEM1024` group alone (ML-KEM-1024, FIPS 203 category 5) with TLS 1.3. It is not hybrid: the session key has no classical share beside the ML-KEM one. Both ends must opt in, because no default group list offers it: a peer with only the default groups, hybrid or classical, is refused at the handshake (`handshake_failure`). For the signer, the TOML equivalent is `signer_tls_policy = "mlkem1024"` under `[mining]`.

Every endpoint, the KMS clients included, logs the negotiated version and group at debug (`tls: negotiated`), and once per process per endpoint kind at warn when a session used a classical group. An endpoint built with `MLKEM1024` alone warns at start-up instead (see below). `pq-only` keeps `X25519MLKEM768` (ML-KEM-768), and CNSA 2.0 asks for ML-KEM-1024. `mlkem1024` gives ML-KEM-1024 alone, not the P-384 hybrid `SecP384r1MLKEM1024` that RFC 10024 names; rustls 0.23.46 does not offer that group, so it waits on rustls. Neither is a CNSA 2.0 profile.

#### Deviation record: `MLKEM1024` alone

`mlkem1024` is an opt-in deviation from the European guidance below. The default stays the hybrid group `X25519MLKEM768`.

- ECCG Agreed Cryptographic Mechanisms version 3.0 (December 2026), section 5.4, note 62: "LWE and MLWE based KEM cryptographic mechanisms shouldn't be used in a standalone way to provide the intended security functionality. Given the maturity of KEM hybridization mechanisms, they shall be combined with a classical cryptomechanism." This is guidance for the EUCC certification scheme. xOneRS has no EUCC certification obligation that we know of. https://certification.enisa.europa.eu/document/download/66de2afa-4863-4115-8253-855a557b6967_en?filename=202612-eccg-acm-3.0.pdf (read 2026-12-06)
- BSI TR-02102-1, version 2026-01, sections 2.1, 2.2 and 2.4: post-quantum KEMs are recommended in hybrid form only. To confirm: this is a summary from research notes, not checked against the document. https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf (read 2026-12-06)
- ANSSI, follow-up position paper on post-quantum cryptography (21 Dec 2023), section 4: end products with PQ mitigation implement hybridation. To confirm: this is a summary from research notes, not checked against the document. https://messervices.cyber.gouv.fr/documents-guides/follow_up_position_paper_on_post_quantum_cryptography.pdf (read 2026-12-06)

This is not an IETF deviation. draft-ietf-tls-mlkem-11, section 6, lists `MLKEM1024` as Recommended=N, which means "not evaluated by the IETF", not prohibited (https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/, read 2026-12-06).

When to prefer `X25519MLKEM768`: it is the recommended choice, and the default. Decision (owner, 7 Dec 2026): keep `MLKEM1024` alone as an opt-in recorded deviation, with its start-up warn. Use it only where your own policy requires category 5 ML-KEM with no classical share. The flags are opt-in on both ends and no default group list offers the group.

An endpoint configured with `MLKEM1024` logs one warn when its TLS config is built at start-up (`tls: configured with MLKEM1024 alone`), before and whether or not any peer completes a handshake: the key exchange has no classical share, ECCG ACM v3.0 section 5.4 note 62 asks that MLWE-based KEMs be combined with a classical mechanism, and `X25519MLKEM768` is the recommended choice. The warn is once per process per endpoint kind: a process that builds several remote-signer clients, RPC listeners, or custody listeners warns once for each kind, and each kind has its own latch, apart from the classical-group warn's. Sessions that then negotiate `MLKEM1024` do not warn again. Tests: `the_custody_mlkem1024_listener_warns_once_at_start_up_without_a_handshake`, `the_remote_signer_client_with_mlkem1024_warns_once_at_start_up_without_a_handshake`, `one_kinds_mlkem1024_warn_does_not_suppress_the_others`.

Review condition: we review this mode when a released rustls version offers `SecP384r1MLKEM1024` (code point 0x11ED, RFC 10024, https://www.rfc-editor.org/rfc/rfc10024.html, read 2026-12-06). rustls 0.23.46, the version in `Cargo.lock`, does not offer it. The mode is kept until that review.
