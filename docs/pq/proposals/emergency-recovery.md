# Proposal: account recovery without ECDSA (written proposal, no prototype)

**Research only.** No code, no consensus rule, no wire byte, no activation. This document asks one question: after ECDSA on secp256k1 is no longer trusted, can an owner of an exposed account that never registered a PQ key prove ownership without a secp256k1 signature, and then move the account to a type `0x50` registration ([../pq-tx-type.md](../pq-tx-type.md))? It follows [accounts-wallets.md](accounts-wallets.md) section 5, which calls recovery "an open question". The emergency path is in [governance-activation.md](governance-activation.md) section 5a; this recovery path is what could thaw accounts that path freezes.

**Result: no-go for a prototype now** (section 7). The size arithmetic does not rule a proof out, but the one input that would decide it, the cost of secp256k1 inside the proof, is not measured on the lab stack. Record: [../lab-results-2026-12-07-leanvm-seed-proof.md](../lab-results-2026-12-07-leanvm-seed-proof.md) (S1 in leanVM: not measured at this pin). The decision stays no-go.

## 1. Statement to prove

An address is `keccak256(pk)[12..]`, where `pk` is the 64-byte secp256k1 public key `[sk]G`. After a break, an attacker can compute `sk` from `pk`, and `pk` is public for every account that has signed. So knowledge of `sk` proves nothing. What an attacker cannot know, if the owner followed the derivation in [../key-tooling.md](../key-tooling.md), is the secret that `sk` was derived from. Two statements are possible.

| Statement | Witness | Works for |
| --- | --- | --- |
| S1: seed | the wallet seed (or a root secret) `r` such that `sk = KDF(r)` and `address = keccak256([sk]G)[12..]` | wallets with a documented, deterministic derivation (BIP-32/39 style). The proof binds the account to `r`. |
| S2: key preimage | `sk` itself, plus a commitment made before the break that binds `sk` to something the attacker cannot recompute | only accounts that wrote such a commitment in time ([dormant-backup.md](dormant-backup.md)) |

A raw `sk` with no earlier commitment (S2 without the commitment) is not a proof: after a break anyone has it. S1 is the only statement that helps accounts that did nothing in advance, and only if the owner still holds `r` and the derivation is public and fixed. A key generated at random with no seed (a bare private key, a hardware wallet that never exposes the seed) has no S1 witness.

The closest analogue is Anza's ed25519 "proof of knowledge of seed" work (from the owner's comment on the issue; its text is its authors' and not verified by us). Ed25519 derives the key from a hash of the seed, so the link is one hash. Secp256k1 keys in common wallets come from HMAC-SHA512 chains and a scalar multiplication, so the link is heavier.

## 2. Where the link to the address sits

| Choice | What the proof contains | Consequence |
| --- | --- | --- |
| In circuit (full) | derivation from `r` to `sk`, scalar multiplication `[sk]G`, Keccak-256 of the public key, comparison with the address | self-contained; heavy: a secp256k1 scalar multiplication over a 256-bit field inside a hash-based proof system |
| Outside the signature, Anza style | a classical signature over the transcript links the key to the public key | fails here: once `sk` can be recovered from `pk`, a forger makes the same classical signature, so the link proves nothing |
| Outside the signature (split) | the proof shows only `commit(r)`; the address link is checked by the chain from a commitment recorded earlier | cheap; works only for accounts with an earlier commitment, so it is S2 under another name |

Only the in-circuit form serves accounts that did nothing in advance. Whether it is feasible on the lab stack (leanVM, [../lab-results-2026-11-27-leanvm.md](../lab-results-2026-11-27-leanvm.md)) is the open input. That lab measured hash-based signature verification and aggregation; it did not measure a secp256k1 multiplication. No number for it exists here, and none is invented.

## 3. Target: a `0x50` registration

On a valid proof the account is registered: `(address → pq_alg, pq_public_key)`, mode `hybrid` is impossible (there is no usable ECDSA part), so the target is a registration that is `pq-only` from the first block. This needs a rule that the type `0x50` registration of [../pq-tx-type.md](../pq-tx-type.md) section 3 does not have today: `mode 0` with the proof in place of the secp256k1 part, valid only while the emergency rule of the governance proposal is active. It is a consensus change, so it belongs to the same fork as the freeze and the owner approves it.

**Precedence over a dormant record (owner decision, forged-record rule F-c).** A valid S1 proof prevails over a dormant backup record ([dormant-backup.md](dormant-backup.md) section 3), before the reveal and after it. S1 needs no classical account, so a completed reveal does not block it. This is a precedence rule only; it does not make S1 buildable, and section 7 still says no-go for a prototype now.

## 4. Replay, front-running and chain id

- **Replay:** the proof's public input includes the chain id, the address, the new `pq_alg`, the new public key and the account nonce. A proof for one chain, one key or one nonce is invalid for any other.
- **Front-running:** the mempool shows the transaction before inclusion. An attacker who sees the proof cannot change the target key without breaking the binding above, so the proof is not malleable. An attacker can still delay or censor. Without a reveal step, the proof is public once broadcast, so a proof of S1 must not leak `r`: zero knowledge is required, not just soundness.
- **Race with a forger:** after a break the forger signs with `sk` too. While legacy signing is allowed, the forger and the owner compete, and the forger wins by paying more. This is why the precondition below is required.

## 5. Size and verify-time arithmetic

Arithmetic from published sizes in this repository; no proof size for this statement is known, so none is given.

- The registration carries the new public key and a PQ signature from the new key as proof of possession: for ML-DSA-65, 1,952 B + 3,309 B = 5,261 B, against 5,329 B of first-use auth bytes in [../pq-tx-type.md](../pq-tx-type.md) section 4 (the difference is the RLP and the secp256k1 part of a hybrid `auth`).
- The recovery proof adds to that. The only proof size measured in this repository is for a different statement (leanVM aggregation of XMSS signatures: 148.3 to 170.4 KiB for 8 to 108 signers, [../lab-results-2026-11-27-leanvm.md](../lab-results-2026-11-27-leanvm.md); lab, not a performance claim). A proof of this statement is at least that kind of size unless shown otherwise, which is about 28 times the 5,340 B first-use auth bytes (arithmetic: 148.3 KiB is 151,859 B). It would be one-time per account, and it must be weighed against the EIP-7934 block limit (8,388,608 bytes) in [../pq-tx-type.md](../pq-tx-type.md) section 4.
- Verify time is a precompile or a protocol check. Its gas needs the cost lab on the assigned hardware ([../cost-lab-plan.md](../cost-lab-plan.md)); none is chosen here.

## 6. Preconditions

- **Legacy signing is disabled for the account** under the emergency rule (governance-activation.md section 5a), at least for exposed accounts without a registration. If a forged ECDSA transaction is still valid, recovery is a race (section 4).
- The wallet used a documented deterministic derivation and the owner holds `r`.
- The proof system and the in-circuit secp256k1 link are reviewed; no PQ proof library is in a shipping crate today and none is added by this document.

## 7. Not covered

- Accounts whose key was never derived from a seed the owner holds (bare random keys, lost seeds).
- Contract accounts: they have no `sk`. Their owners migrate in the contract.
- Accounts exposed and unregistered when the emergency rule starts, whose owner has lost `r`: frozen under the candidate rule.
- Anything signed off chain (bridges, custody, release keys).
- A break that comes with a forged quorum certificate: that is the halt-and-restart route, not a recovery proof.
- Seeds that were stored online, or reused across chains: an attacker with `r` can recover the account first.

**Go/no-go for a prototype: no-go now.** Reconsider it only if a measured cost of a secp256k1 key-to-address link on the leanVM lab stack (host, CPU, commit and method recorded, lab only) shows the statement S1 fits in a proof that is verifiable at a size and gas the owner accepts. Until then this document is the whole deliverable.

Evidence so far: the leanVM sources at pin `351f7ae4` have no secp256k1 arithmetic, no SHA-512 or HMAC primitive and no S1 guest ([record](../lab-results-2026-12-07-leanvm-seed-proof.md)). A native reference vector for S1 (a fixed test seed, a lab-chosen path, the address) is pinned by `labs/pq/tests/s1_reference_vector.rs`. It is not a proof and not a measurement. The decision stays no-go.

Left:

- The leanVM guest for S1 (256-bit prime-field emulation, a secp256k1 scalar multiplication, SHA-512 with HMAC and the BIP-32 chain, Keccak-256 through the native instruction).
- Its measurement (host, CPU, commit and method recorded, lab only).
- The owner's accepted proof size and verify gas limit. No limit is set here.
