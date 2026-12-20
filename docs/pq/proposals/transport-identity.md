# Proposal B1: P2P identity and transport (RLPx, discovery, ENR)

The PQ transport, history, bridges and release research issue, track B research. **Research only. No change to the network, no code in shipping crates.** Gate: [governance-activation.md](governance-activation.md).

Pins: geth-XDC `6fc8e8c2088b7f18264f5663036669d04fa7becf`; xOne `main` of 2026-11-14 (the xOne row of section 1, section 4.1 and option (d) of section 4.3 were refreshed against `main` of 2026-12-07). Rows `T..`, `P..` from [`../inventory.md`](../inventory.md).

## 1. What exists today

| Surface | Today | Row |
| --- | --- | --- |
| RLPx handshake | ECIES on secp256k1 (ECIES_AES128_SHA256) encrypts auth and ack to the peer's static public key; static-static ECDH gives a token; ephemeral ECDH gives the session secrets | T26 |
| RLPx frames | AES-256-CTR with a Keccak-based MAC; symmetric | T27 |
| Node identity | secp256k1 key; node id `keccak256(x || y)`; ENR scheme "v4" signs the record with `crypto.Sign` | T28 |
| discv4 | each packet has a 32-byte hash and a 65-byte secp256k1 signature; XDC sends ping as packet type 5 | T29 |
| discv5 | inherited; ECDH on secp256k1 and an ID signature | T30 |
| DNS discovery lists | secp256k1 signature over an EIP-1459 root | T45 |
| Node key file | `<datadir>/nodekey`, hex, mode 0600, not encrypted | T46 |
| xOne | `xone-net`: discv4 with the XDC ping, own eth/100, eth/101. Default build: RLPx over `reth-ecies` (unmodified, ADR-002 decision 3). A default-off hybrid RLPx v5 handshake (ML-KEM-768 with ECDH) exists behind the Cargo feature `rlpx-pq`, which swaps `reth-ecies` for the vendored copy in `crates/xone-net/src/ecies_pq`, and the flag `--rlpx.pq off\|compat\|on\|strict`: experimental, devnet-only, stage 0 ([`../hybrid-kem.md`](../hybrid-kem.md) section 7). Peer identity stays secp256k1 in every mode: node key, node id, ENR signature and discv4 are unchanged | P07 |

## 2. The two threats, and why they differ

- **Harvest now, decrypt later (HNDL).** A recorded RLPx handshake plus a future quantum computer lets an attacker recover the static key (ECDH on secp256k1 is a discrete-log problem), decrypt auth and ack, and then recover the session secrets (threat model section 6). On XDC the content on the wire is public chain data (blocks, transactions, votes); HNDL exposes timing and pre-inclusion transaction content and which peers talk. The practical impact is lower than for signatures.
- **Impersonation.** Forging a node identity needs the quantum computer at connection time. It is a later, separate concern.

## 3. Assumptions

1. ML-KEM (FIPS 203) is a key-encapsulation mechanism. It protects confidentiality of a session. **It does not authenticate the peer.** Authentication stays on the secp256k1 identity until a PQ signature identity replaces it (threat model section 6).
2. NIST recommends ML-KEM-768 as the default set (IR 8547 Table 5, [S5]). Sizes: encapsulation key 1,184 B, ciphertext 1,088 B, shared secret 32 B (`../standards.md` section 3).
3. Hybrid means both components are needed (AND). A combiner that is secure if either component holds is the NIST IR 8547 section 3.2 reading ([S5]); the combiner and its order must be fixed in the protocol.
4. Wire-only: no consensus rule changes. But a peer that does not speak the new version must still be handled by an explicit policy.
5. No library is chosen; libraries are lab input until reviewed (`../implementations.md`).

## 4. Proposal

### 4.1 Hybrid key establishment in a new RLPx handshake version

Status at `main` of 2026-12-07: a version of this exists as hybrid RLPx v5, default off, behind the Cargo feature `rlpx-pq` and `--rlpx.pq off|compat|on|strict` (experimental, devnet-only, stage 0; refused on every built-in network but the devnets named in [`../hybrid-kem.md`](../hybrid-kem.md) section 7, which has the wire format, the key schedule and the tests). It changes key establishment only: the peer is still authenticated by its secp256k1 node key, and the node key, node id, ENR and discv4 are unchanged. The bullets below are the original proposal text; where they differ from the built v5, `hybrid-kem.md` is the record.

- The initiator adds an ML-KEM-768 encapsulation key to the auth message; the responder returns the ciphertext in the ack. Both messages stay encrypted to the static secp256k1 key as today, so an eavesdropper who breaks only ECDH does not see the KEM material, and one who breaks only the KEM still faces ECDH.
- Session secrets come from one KDF over: the ECDH output, the ML-KEM shared secret, both nonces, and a **transcript hash** of everything exchanged (both node ids, both Hello capability lists, protocol versions, both ephemeral keys, the KEM key and ciphertext). Binding the transcript is what makes a stripped or substituted component change the keys, so a mismatch fails the first MAC instead of silently downgrading.
- The responder proves it derived the same secret by the first frame MAC, as today.

### 4.2 Downgrade resistance

- The set of versions each side offers is inside the authenticated transcript (hash input above). A middle party that removes the new version from one Hello makes the two transcripts differ.
- A node policy `require-pq-transport` (an operator setting in a future release, not proposed as a consensus rule) refuses sessions that do not complete the hybrid handshake. Without it the node accepts old peers (needed during rollout).
- Version negotiation today is `eth/100` and `eth/101` (`spec/net/eth-versions.md`). The hybrid handshake is a transport version, separate from the eth versions, so a peer that offers only an old transport is refused by policy and not by the eth layer.

### 4.3 Identity

Identity stays secp256k1 in this proposal. A PQ identity (a node id derived from a PQ key, a PQ ENR scheme, signed discv4 packets) is blocked by size limits observed at the pin:

| Limit | Value | Source at the pin | Effect |
| --- | --- | --- | --- |
| ENR record | 300 bytes maximum | `p2p/enr/enr.go:46` (`SizeLimit = 300`) | an ML-DSA-65 signature (3,309 B) or public key (1,952 B) does not fit; a PQ ENR scheme needs a different carrier or a hash of the key |
| discv4 packet | 1,280 bytes maximum | `p2p/discover/v4_udp.go:61-64` (`maxPacketSize = 1280`) | a PQ signature does not fit one packet |
| Hello (protocol handshake) message | 2 KiB | `p2p/transport.go:153-160` (`readProtocolHandshake` refuses `msg.Size > baseProtocolMaxMsgSize`), `p2p/peer.go:44` (`2 * 1024`) | a Hello that carries a PQ public key (ML-DSA-65: 1,952 B) or signature is at or over the cap; the KEM material goes in the RLPx auth and ack, not in Hello |
| Protocol message | 10 MiB | `eth/protocols/eth/protocol.go:91-92` (`maxMessageSize`) | not a constraint |

Options for identity, each a research question: (a) keep secp256k1 for identity and add the hybrid key establishment only (this proposal); (b) a PQ identity proven inside the RLPx handshake (the signature travels in the encrypted ack; the size limit of the auth and ack messages was not checked here and a new cap must be stated); (c) keep discovery classical and authenticate the peer after the handshake; (d) a PQ identity carried in a TLS 1.3 handshake (below). DNS tree signatures (T45) and discv4 stay classical in this proposal.

#### Option (d): PQ identity in a TLS 1.3 handshake (proposal, owner decision, not chosen)

**Status: proposal, owner decision, not chosen.** Nothing of it is built in xOne. It is listed so that the owner can compare it with (a) to (c).

What it is:

- The devp2p frames run over a mutually authenticated TLS 1.3 session in place of the RLPx ECIES handshake. Both sides send an ML-DSA certificate (the TLS 1.3 `Certificate` message) and prove the key with `CertificateVerify`. The server asks for a client certificate and refuses a client without one.
- The node id is `keccak256` of the encoded ML-DSA public key (the FIPS 204 public-key encoding), not of the secp256k1 key. A certificate is accepted for its key, not for a CA chain: the id is the trust anchor.
- A new dial URL kind, `pqenode://<id>@<ip>:<port>`, pins that id. A dial refuses a peer whose certificate key hashes to any other id.
- The frame keys come from the TLS exporter (RFC 8446 section 7.5, a fixed exporter label), not from the RLPx key schedule. Key exchange is the TLS group; `X25519MLKEM768` is the hybrid group `xone-tls` already uses for its listeners and clients ([`../keystore.md`](../keystore.md)). Session resumption is refused, so every session proves the certificate key.

Outside reference (not verified by us). Cypher's `PQtest` branch, pinned at commit `afdb0d8ffd0a` (2026-12-06), describes this design with ML-DSA-44. The links below are the citation; we did not build, run or test that code, and none of it is copied here.

- README, "Retiring legacy authentication for new blocks" and the phase P4 row of "Post-quantum rollout status" (their claim of a multi-node rehearsal, not verified by us): <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/README.md#retiring-legacy-authentication-for-new-blocks>
- Transport configuration, ML-DSA-44 key and id rule: <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/p2p/pqtransport.go#L20-L30>
- TLS 1.3 only, `X25519MLKEM768`, an ALPN that names a network domain, no session tickets, a self-signed ML-DSA-44 certificate: <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/p2p/pqtransport.go#L32-L55>
- Handshake checks (ALPN, group, no resumption, exactly one ML-DSA-44 peer certificate, dialed id must match, client certificate required) and exporter-derived frame keys: <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/p2p/pqtransport.go#L57-L118>
- `pqenode://` URL parser: <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/p2p/enode/urlv4.go#L83-L118>
- Separate key file and an admin method on the local IPC socket that returns the dial URL; a peer URL of the other kind is refused: <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/node/node.go#L494-L507>, <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/node/api.go#L63-L108>
- Local and handshake id taken from the PQ key when the PQ transport is on: <https://github.com/CypherTroopers/cypher/blob/afdb0d8ffd0a/p2p/server.go#L509-L535>

Sizes. The ENR cap, the discv4 packet cap and the Hello cap of the table above are not on this path: the key and the signatures travel in TLS handshake messages, not in an ENR, a discovery packet or Hello. TLS has its own limits on a handshake message and on the certificate list, and a TLS library can set a lower limit of its own; neither was checked here, so option (d) needs its own budget before any code.

| Item | ML-DSA-44 | ML-DSA-65 | Source |
| --- | --- | --- | --- |
| Public key, raw | 1,312 B | 1,952 B | FIPS 204 Table 2 ([`../standards.md`](../standards.md) section 3) |
| Signature (`CertificateVerify` and a self-signature), raw | 2,420 B | 3,309 B | FIPS 204 Table 2 |
| Key plus one signature, lower bound for one certificate without DER framing, names or extensions | 3,732 B | 5,261 B | arithmetic (key + signature) |
| Key plus two signatures (certificate self-signature and `CertificateVerify`), lower bound per side | 6,152 B | 8,570 B | arithmetic |
| ML-DSA-65 server-leaf certificate, DER | not in the fixtures | 5,604 B | lab fixture record: `labs/pq/tests/tls_mldsa_certs.rs` (`server_der`), result table in [`../keystore.md`](../keystore.md); a CA-signed leaf, not a self-signed one. A fixture size, not a handshake size: it leaves out `CertificateVerify`, the key exchange shares and every other handshake message |

Each side sends at least one certificate and one `CertificateVerify` per connection, so the per-side lower bound above (arithmetic) applies twice per connection. No time or CPU figure is given: nothing was measured.

Risks and limits of option (d):

- **A separate id space and a separate transport.** A PQ node id is not a secp256k1 node id, so a node has two ids and peers of one kind cannot reach peers of the other. Static and trusted peer lists, peer scoring, bans and metrics keyed by node id need a rule for which id they use.
- **Discovery stays classical.** discv4, discv5, ENR and DNS lists (T29, T30, T45) still carry secp256k1 records; `pqenode://` URLs are given out of band (static or trusted peers). Discovery of PQ peers is a separate question.
- **Two node keys.** The node keeps the secp256k1 node key (T46: hex, mode 0600, not encrypted) and an ML-DSA key in its own file. How the PQ key is stored at rest (plain, or the encrypted `xone-pq-1` keystore format of [`../keystore.md`](../keystore.md)), its file mode, and how it is rotated are open; see the [key usage rule](../key-tooling.md#key-usage) for keeping roles on separate keys.
- **No mixing.** A node on the PQ transport refuses classical peer URLs and a classical node refuses `pqenode://` URLs, so a network that uses it splits into two peer graphs during any rollout.
- **Devnet only.** Like `--rlpx.pq`, it would be default off, out of every release build, and refused on chains 50 and 51. No fork row, no consensus change, no mainnet wire change.
- **Library and lab status.** ML-DSA certificates in rustls are "accepted by the library, lab-tested, not supported" ([`../keystore.md`](../keystore.md)); any transport code would start in `labs/pq` under that status.

### 4.4 Budgets

- Added handshake bytes (arithmetic): 1,184 B in auth and 1,088 B in ack for ML-KEM-768, plus any PQ identity signature if option (b). Per connection, once.
- Added handshake CPU: not measured. The cost lab has no ML-KEM row (`../lab-results-2026-11-11.md` section 8; `docs/pq/cost-lab-plan.md` Q6 plans it).
- Frames: unchanged, symmetric (T27). Grover-type margins for AES-256 are outside the analysis (threat model section 1).
- Flood: a handshake from an unauthenticated peer makes the responder do one encapsulation. A per-source rate limit and the existing peer caps apply; the cost needs Q6.

## 5. Mixed versions and rollback

- A node with the new transport and policy off talks to old and new peers; with the policy on it refuses old peers. During rollout, mixed networks are the default state.
- No consensus effect: blocks, votes and transactions are unchanged, so a transport bug cannot change a state root. It can partition the peer graph (availability).
- Rollback is a release rollback: the old transport still works with every peer. This holds for the RLPx proposal of sections 4.1 and 4.2 only. Under option (d) of section 4.3 a node that rolls back to the classical transport cannot reach peers that stay on the PQ transport (no mixing), so a rollback of option (d) has to be coordinated across the peers that use it.
- The fallback of ADR-002 (vendor `reth-ecies` into `xone-net`) matters here: the hybrid handshake cannot be built on an unmodified `reth-ecies`; a vendored copy or an own implementation of the handshake is needed. That is an ADR-002 re-open question for the owner.

## 6. Devnet vector plan (no activation)

| Vector | Expect |
| --- | --- |
| V-C1 hybrid handshake between two xOne nodes, fixed ephemeral keys and KEM randomness | both derive the same session keys; fixed bytes for auth, ack and first frames |
| V-C2 ciphertext or KEM key bit-flipped | first MAC fails; connection closed |
| V-C3 Hello with the new version removed by a middle party | transcripts differ; connection fails |
| V-C4 old peer connects to a `require-pq-transport` node | refused with a typed reason |
| V-C5 old peer connects to a node with the policy off | classical session as today |
| V-C6 replay of a recorded auth message | no session (fresh nonces) |
| V-C7 two independent clients over the same vectors | identical derived keys |

## 7. Open questions

1. Which hybrid combiner and KDF; NIST guidance on combiners must be read at the time (not cited here beyond IR 8547 section 3.2).
2. Identity option (a), (b), (c) or (d).
3. Whether the node key file needs encryption at rest for PQ keys (T46 stores it unencrypted).
4. Whether to build on `reth-ecies` (not possible without change) or vendor it (ADR-002 decision 5).
5. If identity option (b) or (d) uses a PQ node key, which signing and authentication roles need separate key pairs? See the [key usage rule](../key-tooling.md#key-usage).
6. Option (d) parameter set: ML-DSA-65 (the repo default) or ML-DSA-44 (the choice in Cypher's `PQtest` branch, not verified by us). Sizes for both are in the option (d) table.
7. Option (d) key file: plain or encrypted at rest, file mode, path option, rotation, and whether one ML-DSA key may also serve any other role.
8. Option (d) size budget: the TLS handshake-message and certificate-list limits, and the limit of the TLS library used, that the certificates and `CertificateVerify` must fit.
9. Option (d) rollout: how PQ peers are found while discovery stays classical, and whether a node may ever run both transports or must refuse mixing as proposed.
10. Option (d) dial URL: whether the `pqenode://` URL is given out only on the local IPC socket, and the exact ALPN and exporter labels.
