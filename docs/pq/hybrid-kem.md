# Hybrid RLPx key establishment: BEP-708 RLPx v5 (lab)

Active on QNet (chain 5051, devnet) from block 0: the built-in QNet profile (`--network qnet`) runs `--rlpx.pq strict` from genesis (a transport rule, not a fork row, so no later block applies). The project's QNet validators run `strict`; the public QNet RPC node runs `on` and accepts classical peers ([`docs/ops/qnet5051-public-rpc.md`](../ops/qnet5051-public-rpc.md)). Not active on any other network: devnets 551 and 2040 accept the flag as an opt-in, default off, and every other built-in network refuses it. Every other network keeps today's ECIES handshake. The default is `pq_hybrid_enabled() == false` in `crates/xone-net/src/rlpx.rs`. The old `xpq` capability is removed; a peer that sends `xpq` gets the same eth version and the same sub-protocols as without it (`hybrid_handshake_is_off_and_xpq_is_just_an_unknown_cap`). The prototype lives in the non-shipping lab, `labs/pq/src/rlpx_v5.rs` and `labs/pq/src/kem.rs`, and no shipping crate depends on `fips203` (`labs/pq/tests/no_ship.rs`). The design follows [proposals/transport-identity.md](proposals/transport-identity.md).

Since 6 Dec 2026 the lab models BSC's draft **BEP-708**, "Post-Quantum Hybrid Key Exchange for the BSC P2P Transport (RLPx v5)" (bnb-chain/BEPs PR 708, head `d8e69623`, created 14 Aug 2026, still open), instead of our earlier xOne-only one-step combiner. Reasons: it is a public, go-ethereum-family wire format with a negotiation and downgrade story; its transcript closes the open transcript question; it ships without a hard fork. Whether xOneRS ships it, and when, is an open owner decision.

## 1. Algorithms

- **Classical:** secp256k1 ephemeral ECDH, the x coordinate, as RLPx v4 does today (`Z_c`). Kept: it is the only secret tied to the authenticated node key through `sig`.
- **Hybrid group:** `X25519MLKEM768`, `kem-group = 0x11EC` (the IANA TLS codepoint). Shares: `kem-init-share = ek(1184) || x25519_pub(32)` (1,216 B), `kem-resp-share = ct(1088) || x25519_pub(32)` (1,120 B). ML-KEM first, as in RFC 10024.
- ML-KEM is used only for key establishment. It is never a node identity or a consensus signature. Authentication stays secp256k1: this protects recorded traffic, it does not stop a live attacker who can break secp256k1.

## 2. Key schedule (BEP-708 section 4)

```text
transcript = keccak256(auth || ack)                  // full on-wire messages, size prefix and ECIES included
ikm        = Z_pq(32) || Z_x(32) || Z_c(32)
salt       = keccak256(initiator-nonce || recipient-nonce)
okm        = HKDF-Expand(HKDF-Extract(salt, ikm), "rlpx-v5 keys" || transcript, 96)   // HMAC-SHA256
shared-secret = okm[0:32], aes-secret = okm[32:64], mac-secret = okm[64:96]
```

- The frame layer (AES-256-CTR, Keccak MAC, MAC init from `mac-secret` and the nonces) is unchanged; only the derivation of the two secrets changes.
- **The transcript question is closed by construction.** The transcript holds only data that exists before the key: both versions, the group, `ek`, `ct`, both X25519 keys, both nonces, the initiator's `sig` (which yields its ephemeral key) and the recipient's ephemeral key. This is the SP 800-227 section 4.6.2 shape (secrets plus ciphertexts and encapsulation keys in the KDF input). The Hello is not in the transcript; `pq-capable` in Hello is a second, post-key downgrade check.
- No caller supplies a transcript: `kem::handshake` builds it from the messages it exchanges. Tests flip each ack field once (ephemeral key, nonce, `ct`, X25519 key) and substitute the transcript, and each change gives different secrets (`labs/pq/tests/rlpx_v5.rs`).
- The result stays secret while any one of `Z_pq`, `Z_x`, `Z_c` does (all three are full-entropy inputs to one HKDF-Extract; SP 800-56C Rev. 2 section 2 allows the concatenation).

## 3. Message flow and negotiation (BEP-708 sections 3, 5, 6)

1. **auth:** v4's `[sig, initiator-pubk, initiator-nonce, auth-vsn]`, with `auth-vsn = 5`, then `kem-group`, `kem-init-share` as EIP-8 trailing elements. A v4-only peer reads the first four and ignores the rest.
2. **Recipient order:** ECIES-decrypt, RLP-decode, verify `sig`, and only then check the share length, run the FIPS 203 section 7.2 modulus check on `ek`, encapsulate and do X25519. An unauthenticated peer cannot cause PQ work.
3. **ack:** `[recipient-ephemeral-pubk, recipient-nonce, ack-vsn = 5, kem-group, kem-resp-share]`. The group must equal the auth's.
4. **Fallback:** a v4 session happens only when a valid v4 ack arrives in-band. A reset, timeout or abort never causes a v4 retry; the next attempt to that peer is v5 again.
5. **Downgrade detection:** the peer's signed ENR has `pqkex >= 1`, or both Hellos carry `pq-capable = 1`, but the session is v4. Stage 1: WARN and a metric. Stage 2 and later: disconnect with reason `0x10`.
6. **Modes (`--rlpx.pq`):** `off` (v4 only), `compat` (v5 preferred, may send v4 when the ENR shows no support), `on` (always offer v5, enforce detection per stage), `strict` (abort anything that is not v5). Validator-to-sentry links are the intended `strict` users.

In the lab these rules are functions with tests (`recipient_reply`, `initiator_outcome`, `first_offer_v5`, `retry_offers_v5`, `downgrade_event`, `on_downgrade`). No xOneRS flag exists yet: `--rlpx.pq` would be that work.

## 4. Vectors and cross-checks

- RFC 5869 test case 1 (HKDF-SHA256) and RFC 7748 section 6.1 (X25519, plus the all-zero rejection) pass.
- `labs/pq/testdata/bep708_lab_vector.tsv`: one deterministic handshake (ML-KEM seed, encapsulation randomness, X25519 keys, nonces). `labs/pq/xcheck/bep708` recomputes it with the Go standard library (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`; `go run . ../../testdata/bep708_lab_vector.tsv`) and matches byte for byte: ek from seed, `Z_pq` by decapsulation, `Z_x`, transcript, and all three secrets. That is a second-implementation check of the key schedule as we read the spec.
- **Not a BSC interop vector.** BSC has published no implementation or vectors for BEP-708 (bnb-chain/bsc searched 6 Dec 2026). The lab messages are `size || plain RLP body` with a stand-in `sig`; the real ECIES envelope and EIP-8 padding are reth-ecies's and are not modelled.
- Negative cases (BEP-708 section 8 item 3): wrong share length, group mismatch, `ek` failing the modulus check and malformed RLP all abort; none is answered with a v4 ack.

## 5. Where the lab reads BEP-708 strictly, and gaps in the draft

- **Share length (draft contradicts itself).** Section 6.2 says a v5 auth with a wrong-length share gets a **v4 ack**. Section 5 says a malformed share "MUST cause the handshake to be aborted, not downgraded", and section 8 lists wrong length as a must-abort vector. The lab follows sections 5 and 8 and aborts: a malformed share means a broken or non-conforming peer, and aborting keeps "a valid in-band v4 ack" as the only way to a v4 session.
- **X25519 all-zero output.** BEP-708 does not say; RFC 10024 requires the check. The lab aborts.
- **Zeroising.** Section 4.3 requires it. The lab zeroises `ikm`, `prk`, `okm` and X25519 keys; `fips203 0.5.0` handles `dk`.
- **Hello field.** `pq-capable` is a trailing Hello element; reth's Hello type would need it (not modelled).

## 6. Cost

From [lab-results-2026-11-17-mlkem.md](lab-results-2026-11-17-mlkem.md) (single shared host, not a target) for the earlier design: a whole hybrid key agreement, both sides in one process, had a p50 of about 310 µs, about 150 µs of it the two secp256k1 ECDH operations and 152 µs ML-KEM keygen, encaps and decaps. v5 adds two X25519 operations and two HKDF runs; `--kem N` now reports `v5_key_schedule` and `v5_hybrid_handshake` (not yet re-measured). Extra bytes per connection: +1,223 B auth and +1,127 B ack (BEP-708 section 3.3; the lab test checks both numbers on the RLP bodies).

## 7. Status: experimental, devnet-only, stage 0

- **Built.** Cargo feature `rlpx-pq` (default off; in no default release artifact, only in the separate `-pq` artifact of `ci/release.sh`) on `xone-net`, `xone-node` and `bin/xone`. It swaps `reth-ecies` for the vendored copy in `crates/xone-net/src/ecies_pq` and takes ML-KEM-768, X25519 and HKDF-SHA256 from `aws-lc-rs` (already linked for TLS; [implementations.md](implementations.md) section 2b). The default build keeps unmodified `reth-ecies` and today's bytes (ADR-002 note of 7 Dec 2026).
- **Flag.** `--rlpx.pq off|compat|on|strict`, default `off`. Without the feature, any other value stops the start. Any value but `off` stops the start on every built-in network except devnets 551 and 2040 and QNet 5051 (an allowlist built from the network lists, so Ephemery, whose id moves with each reset, and any new built-in network are refused until the owner decides); a chain id no built-in network uses is accepted. On QNet (`--network qnet`) the default is `strict` and a weaker value stops the start.
- **Wire.** The v5 tail in auth and ack, the key schedule of section 2, `pq-capable = 1` as the trailing Hello element when the flag is not `off`, the ENR key `pqkex = 1` in our discv5 record when the flag is not `off`. The `xpq` capability is gone.
- **Stage 0 behaviour.** A downgrade event (section 3 item 5) is logged and counted, never a disconnect. `compat` offers v5 only to a peer whose verified ENR is known to carry `pqkex`; the node does not yet hand a peer's ENR to the dialer, so a `compat` dial is v4 and a `compat` listener answers v5 when asked.
- **Metrics.** `xone_p2p_rlpx_handshakes_total{kind="pq"|"legacy"|"failed"}`, `xone_p2p_rlpx_refusals_total{reason="pq_required"|"invalid_pq_extension"|"hello"}`, `xone_p2p_peers_by_transport{transport="pq"|"legacy"}` and `xone_p2p_rlpx_downgrade_total` (only in a build with the feature), and `xone_p2p_pq_hybrid_enabled`. A `pq-devnet` build adds `xone_p2p_rlpx_mode{mode="off"|"compat"|"on"|"strict"}` (the configured mode, one-hot) and the ethstats `pq-transport` event. Points of increment and alerts: [docs/ops/pq-monitoring.md](../ops/pq-monitoring.md).
- **Tests.** `crates/xone-net/tests/rlpx_pq.rs`: the copy against unmodified `reth-ecies` both ways, v5 to v5, v5 against v4, `strict`, the section 8 negative cases, the lab vector through the shipping key schedule. Key generation and encapsulation are random in `aws-lc-rs`, so the vector enters `Z_pq` as data.
- **Not done, owner actions.** Any use on a built-in network other than devnets 551 and 2040 and QNet 5051, such as chains 50, 51, 1, 11155111, 560048 or 5551 (including an interop run against geth-XDC on Apothem, not before 16 Dec 2026 00:05 IST), enabling the feature in a default release artifact or moving past stage 0 (default on, enforcement), and any public statement about it. A local-devnet interop run against a v4 geth-XDC node is the remaining check for this stage.
- Interop with a BSC client once one exists. BEP-708 is an open draft.
- No claim is made about quantum resistance or performance.
