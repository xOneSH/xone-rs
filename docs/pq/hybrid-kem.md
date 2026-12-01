# Hybrid RLPx key establishment: combiner and capability

Groundwork only. Every network keeps today's ECIES handshake. The capability exists as a name and a disabled rule in `crates/xone-net/src/rlpx.rs` (`PQ_HYBRID_CAP = "xpq"`, `pq_hybrid_enabled() == false`). It is never put in our Hello, because the Hello is built only from eth versions and named sub-protocols. A peer that sends it gets the same eth version and the same sub-protocols as without it (`pq_hybrid_capability_is_ignored_while_disabled`). The prototype lives in the non-shipping lab, `labs/pq/src/kem.rs`, and no shipping crate depends on `fips203` (`labs/pq/tests/no_ship.rs`). The design follows [proposals/transport-identity.md](proposals/transport-identity.md).

## 1. Algorithms

- **Classical:** secp256k1 ephemeral ECDH, the x coordinate, as RLPx does today.
- **PQ:** ML-KEM-768 (FIPS 203). This is the IR 8547 Table 5 default (category 3). Its sizes are pinned by test: encapsulation key 1,184 B, ciphertext 1,088 B, shared secret 32 B.
- ML-KEM is used only for key establishment. It is never a node identity or a consensus signature. The node identity stays the secp256k1 node key (a PQ identity is a separate decision).

## 2. Combiner

The SP 800-56C Rev. 2 one-step KDF (section 4.1, option 1, H = SHA-256), over the concatenated shared secret that SP 800-56C Rev. 2 section 2 and SP 800-227 section 4.6 allow for a hybrid:

```text
K = SHA-256( 0x00000001 || Z_ecdh(32) || K_mlkem(32) || "xone-rlpx-hybrid-v1" || transcript_hash(32) )
```

- `transcript_hash` covers, in order: both node ids, both Hello capability lists, the protocol versions, both ephemeral secp256k1 keys, the ML-KEM encapsulation key, and the ciphertext.
- The key stays secret if either `Z_ecdh` or `K_mlkem` stays secret: both are inputs to one hash, and either one alone is a full-entropy 32-byte secret (SP 800-227 section 4.6).
- Changing any component, or the transcript, changes `K` (lab test `every_component_and_the_transcript_bind_the_key`). A stripped or substituted part therefore fails the first frame MAC; it does not give a weaker session.
- ML-KEM implicit rejection gives an unrelated secret for a tampered ciphertext. The result is the same: a MAC failure, never an error that tells the attacker which part failed.

## 3. Message flow (when enabled, not in this build)

1. **auth (initiator):** today's ECIES auth, plus the ML-KEM encapsulation key `ek`, in an extension field that old peers ignore by the EIP-8 rules.
2. **ack (responder):** today's ack, plus the ciphertext `ct = Encaps(ek)`. A responder without the capability sends a plain ack.
3. Both sides derive `K` with the combiner and use it where ECIES uses its ECDH-derived secret.
4. **No fallback:** if both Hellos list `xpq` and the ack has no ciphertext (or the reverse), the session is dropped. It is not downgraded to classical-only. This is checked after the Hello exchange against the capability lists, which are in the transcript.

Before activation the rule is `pq_hybrid_enabled() == false`, so step 1 never sends `ek`, and an incoming extension is ignored as today.

## 4. Cost

From [lab-results-2026-11-17-mlkem.md](lab-results-2026-11-17-mlkem.md) (single shared host, not a target): a whole hybrid key agreement, both sides in one process, has a p50 of about 310 µs. About 150 µs of that is the two secp256k1 ECDH operations, and 152 µs is ML-KEM keygen, encaps and decaps. The combiner is 0.14 µs. The extra bytes are 1,184 B in auth plus 1,088 B in ack, once per connection.

## 5. Left for activation

- The exact auth/ack extension encoding, with vectors in two clients (Gate Q-4).
- A production ML-KEM implementation registered in [implementations.md](implementations.md) and audited. `fips203 0.5.0` is lab input only.
- The Apothem default switch (the PQ fork activation plan section 6). Mainnet is not changed by this plan.
