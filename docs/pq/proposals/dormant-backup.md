# Proposal: a dormant PQ backup record for an account

**Research and design only.** No code, no consensus rule, no wire byte, no fork row, no activation. The pinned vectors are a plan for the type `0x50` devnet work, not tests. Today `mode 0` of [../pq-tx-type.md](../pq-tx-type.md) section 3 means "register": one scheme, the full public key stored, and the account becomes `hybrid` at once. This proposal adds a second, smaller act: **record a commitment to a backup PQ key, change nothing about how the account signs now.**

Reference: the Solana PQ key registry and ERC-8810 (Draft; texts are their authors' and not verified by us). The model here follows the ERC-8810 style, option (b) below.

## 1. Why

- A `mode 0` registration costs 5,329 B of auth bytes for ML-DSA-65 and stores the full key (arithmetic, [../pq-tx-type.md](../pq-tx-type.md) section 4: 3,374 B once registered, with a 1,952 B public key). That is too heavy and too final for an owner who only wants a safety net.
- The emergency path ([governance-activation.md](governance-activation.md) section 5a) needs a way to tell, at the switch height, which exposed accounts had prepared. A commitment made before the cutoff is that signal.
- A recovery proof ([emergency-recovery.md](emergency-recovery.md)) is heavy and may not be feasible. A commitment is a cheap alternative for accounts that act in time.

## 2. Options

| Option | What the chain stores | Cost | Verdict |
| --- | --- | --- | --- |
| (a) Full registration only (today) | `(address → pq_alg, full public key)`, account becomes `hybrid` | 1,952 B key for ML-DSA-65; account behaviour changes now | Rejected as the only path: forces a mode move for owners who want a backup only, and gives no multi-scheme backup. Stays as `mode 0`. |
| (b) Dormant commitment | `(address, family) → keccak256(alg_id \|\| pk)` and a `contested_at` marker | 32 B per record | **Chosen.** The key is revealed only when used. |
| (c) Commitment to a Merkle root of several keys | one 32 B root over many scheme keys | 32 B, plus Merkle path (about 32 B per level) at reveal | Rejected for v1: needs a leaf format and a path rule for a benefit that (b) gives with one record per scheme family. Revisit if families multiply. |

## 3. Rules for option (b)

1. **Commitment.** `C = keccak256(alg_id || pk)`, with `alg_id` the two-byte big-endian xOne id ([../algorithm-ids.md](../algorithm-ids.md)) and `pk` the full public key at its exact FIPS size. The commitment hides nothing the owner needs hidden after reveal; it only binds the key early.
2. **Chain id in the digest.** The registration digest includes `chain_id`, the address, `alg_id`, `C` and the account nonce. A record cannot be replayed on another chain.
3. **Only the account's own secp256k1 signature.** The write is signed by the account with secp256k1 alone (no PQ part, since it is a commitment, not a key). **No EIP-7702 delegate** may write or change a record: a delegated code path would let a contract override the owner's classical authority.
4. **One commitment per scheme family.** Families are: module-lattice signatures (ids `2`, `3`), hash-based stateless signatures (id `4`). A second write for the same family is a change, handled by rule 5. Stateful ids (`6`) are never recorded (not an account scheme).
5. **First write is final against ECDSA; later writes are contested.** While ECDSA is trusted, the first write sets `C`. A later, different write for the same family signed with secp256k1 does not replace `C` at once (it is a replacement request under section 3a): the chain records `contested_at = block height` and keeps the first `C`. After a break, a forger can sign a second write, so the first one must win. A contested record is still usable by its original key holder; the marker tells wallets and the emergency rule that the record was attacked. Re-writing the same `C` is a no-op.
6. **No immediate replacement or removal.** An ECDSA-authorised write never replaces or removes a record at once. Replacement and removal exist only through the delayed path and the freeze of section 3a (proposed, owner to confirm). Rotation and retirement of a family beyond that are the job of the rotation and retirement design (not written yet); a retired id leaves the record unusable but still present.
7. **`mode 0` and classical accounts are unchanged.** A record does not change which transaction types the account may send. A classical transaction from an account with a record stays valid until the emergency rule or a later fork says otherwise. This proposal changes no existing envelope.

### 3a. Replacement, removal and freeze rules (proposed, owner to confirm)

These four rules come from the owner's plan additions of 7 Dec 2026. They are research text: no code, no consensus rule, no fork row. They refine rules 5 and 6 above.

1. **Delayed ECDSA replacement or removal.** A replacement of `C`, or a removal of the record, authorised by secp256k1 takes effect only after a delay of **30 days (the owner's estimate, not measured and not derived here; the value is open)**. Until then the old `C` stays in force and the request is pending. During the delay a PQ signature made under the current commitment (the key that `C` commits to, revealed with that signature) cancels the pending request. A request that is cancelled leaves `contested_at` set, as in rule 5.
2. **Freeze.** The freeze takes effect at the cutoff block: the block of the network-authorised decision that follows break evidence (evidence alone only starts preparation, see [governance-activation.md](governance-activation.md) section 5a), or a scheduled cutoff block fixed in advance. Both use the same rule. At the cutoff block, every ECDSA-authorised registration, replacement and removal freezes, and every pending one is cancelled. **Precedence:** a request whose delay ends in the cutoff block or later is still pending and is cancelled; only a request that matured in an earlier block took effect. This is the tier 2 wording of section 9.1; the cutoff block and who sets it stay open (section 8, item 2).
3. **After the freeze.** A change to a record needs a PQ signature under the current commitment. A secp256k1 signature alone changes nothing.
4. **No commitment at the freeze.** An account with no commitment when the freeze starts cannot register one with ECDSA afterwards. Its balance falls under the policy for unmoved balances (owner decision D-10), which is not chosen.

Cost, from the text and not run: a stolen secp256k1 key can still start a replacement before the freeze, and the owner defeats it only by signing with the PQ key within the delay, so an owner who is offline for the whole delay loses the record. The delay also holds a removal for as long, so a refundable deposit (section 9.3) is returned no sooner than the delay after the request. Rules 1 to 3 need two devnet vectors, V-e and V-f in section 7; nothing runs yet.

### Cutoff rule for entries made before a break

The emergency candidate rule (P2, governance-activation.md section 5a) lets an account with a registration or **a commitment written before the cutoff height** keep spending after height `H` only through a type `0x50` path (a hybrid or pq-only transaction, or the `mode 0` reveal below). Legacy transactions from that account are invalid after `H` like any other. The cutoff is the block at which evidence for the emergency was accepted, and a record written after it does not count: a forger could write one. A `contested_at` before the cutoff does not disqualify the record; one after it never does either, because the first write already stands. The cutoff height and who sets it are for the owner.

**Forged first record.** The cutoff is reactive, so a party that can forge secp256k1 signatures can write the first record for an exposed account before it. Under rule 5 that record counts and is final against the owner's later secp256k1 writes. ERC-8810 says: "The registry cannot tell whether a first registration came after a private break." (ERC-8810 is a Draft; the quote is its authors' and is not verified by us.) The owner decided forged-record rule F-c for this case: a valid S1 seed proof ([emergency-recovery.md](emergency-recovery.md) section 3) prevails over a record, before the reveal and after it, and S1 needs no classical account. Rule F-c is a precedence rule only. S1 is no-go for a prototype now, and an owner with no seed has no protection from it.

### Reveal

To use the backup after the switch, the owner sends a type `0x50` transaction with `mode 0` carrying the full `pk` (and `alg_id`). Valid if `keccak256(alg_id || pk) = C` for that family, the PQ part verifies, and the account is classical or has no registration for that family. The effect is the registration of section 3 of [../pq-tx-type.md](../pq-tx-type.md), with the PQ-only target if the secp256k1 part is not available (see emergency-recovery.md section 3). The wrong `pk`, a different family or a retired id is invalid.

## 4. Derivation and custody

- **Per-scheme derivation.** Each scheme key derives from the wallet root and its own id and index ([../key-tooling.md](../key-tooling.md) section 1): one backup covers every family, and the keys are unrelated across families. A root from the wallet BIP-39 seed (so one backup also covers classical keys) is specified for the lab only, as `KMAC256(K = seed, X = empty, L = 256, S = "xone-pq-root-from-bip39-v1")` with pinned vectors ([../key-tooling.md](../key-tooling.md) section 1). It is a lab rule, not a production wallet rule.
- **Custodian flow.** A custodian that holds many accounts writes one record per account and family from a derived key held offline, and keeps the reveal key outside the hot-wallet signer. A record write is a secp256k1 signature, so it makes the public key recoverable; a wallet must warn an account that has never signed on this chain before it writes a record. Wording for the user-facing note is in the roadmap and anti-scam drafts (internal; publishing needs the owner).
- **Offline check.** A wallet can compute `C` from a key file with the lab tool ([../key-tooling.md](../key-tooling.md) section 2) and compare it with the chain before relying on it.

## 5. Id table: xOne `u16` to EIP-7932 byte

EIP-7932 is a Draft (not verified by us). It assigns its own algorithm type bytes. The table is to be filled from the EIP text when it is final; **no byte is assigned here**, and xOne ids are not EIP-7932 types ([../algorithm-ids.md](../algorithm-ids.md)).

| xOne id | Scheme | Family | EIP-7932 byte |
| --- | --- | --- | --- |
| `0x0002` | ML-DSA-65 | module-lattice | to be filled |
| `0x0003` | ML-DSA-87 | module-lattice | to be filled |
| `0x0004` | SLH-DSA-SHA2-128s | hash-based stateless | to be filled |
| `0x0006` | leanXMSS-Keccak256-2L16 | stateful | none (xOne-local; never recorded) |

The commitment uses the xOne id. If the activation fork adopts EIP-7932 bytes, it must map every committed record or freeze the xOne id in the preimage; changing the preimage changes every `C`.

## 6. Size arithmetic (arithmetic, not a measurement)

- Record: 32 B (commitment) plus a marker; one per account and family.
- Write transaction: today's ECDSA transaction plus about 32 B of data and the chain id; no PQ bytes.
- Reveal: the first-use auth bytes of [../pq-tx-type.md](../pq-tx-type.md) section 4 (5,329 B for ML-DSA-65, 7,287 B for ML-DSA-87, 7,954 B for SLH-DSA-SHA2-128s). Paid once, only by owners who need the backup.
- Compared with option (a) at write time: 32 B against 5,329 B for ML-DSA-65, so the added bytes are about 167 times fewer (5,329 / 32 = 166.5; the transaction envelope is common to both).

## 7. Devnet vector plan (added to the type `0x50` work; nothing here runs yet)

All on a private devnet only. Each needs two independent clients before any claim.

| Vector | Expect |
| --- | --- |
| D-1 set a commitment while ECDSA is trusted | record stored, account behaviour unchanged |
| D-2 a second ECDSA write for the same family with a different `C` | first `C` kept, `contested_at` set, no value change |
| D-3 a classical transaction from an account with a record | valid |
| D-4 reveal after the devnet switch height with the right `pk` | registration succeeds |
| D-5 reveal with a wrong `pk` | rejected |
| D-6 reveal with a different family than the record | rejected |
| D-7 reveal for a retired id | rejected |
| D-8 write signed through an EIP-7702 delegate | rejected |
| D-9 write with a wrong chain id | rejected |
| V-a a forger writes the first record before the cutoff | record counts and is final under rule 5 (rule F-c changes only the precedence below) |
| V-b the owner writes a different record for the same family before `H` | first `C` kept, `contested_at` set; with rule F-c a valid S1 proof still prevails over the record |
| V-c the forger reveals after `H` | reveal valid by section 3; with rule F-c a valid S1 proof prevails over the revealed record |
| V-d a valid S1 proof against a record, before and after the reveal, for an account with no classical part | S1 registration wins (rule F-c); not runnable, there is no S1 prototype |
| V-e ECDSA replacement request, then a PQ signature under the current `C` inside the delay (section 3a) | request cancelled, old `C` kept |
| V-f ECDSA replacement or removal request pending at the freeze, made after it, or maturing in the cutoff block (section 3a) | request cancelled, new one refused; one matured in an earlier block stands |

The native type `0x50` tests wait for the type `0x50` implementation (a pinned Rust test of the protocol record is not added in this step). The rotation and recovery flows also run today as a plain-EVM contract account, with no fork (section 7.1).

### 7.1 Plain-EVM prototype: flows and gas (lab, no fork)

`labs/pq/tests/pq_account.rs` (`cargo test -p pq-lab --test pq_account`) runs a hand-assembled contract account in memory under XDC mainnet rules (block 99,000,000). ECDSA goes through ECRECOVER (0x01). ML-DSA-65 goes through the devnet-only lab precompile 0x0113, which the harness switches on in its own `PrecompileRow` (`pq_devnet`, `xone-evm` dev-dependency feature `pq-devnet`); no chain row has it. Both signatures follow the separability rule of [../hybrid.md](../hybrid.md): the PQ part signs the preimage `M` (chain id, account, nonce, calldata prefix), the ECDSA part signs `keccak256(M)`. Covered: register (D-1 style, mode 0 to hybrid), spend needing ECDSA and PQ, mode 3 rotation (current PQ, new PQ, ECDSA; the old key is then refused), the dormant commitment (D-1, D-2, D-9), reveal and recovery with the committed key (D-4, D-5, D-6), and refusals for a wrong `pk`, a wrong family, a wrong id, a wrong chain id, replay, trailing bytes and tampering of every signed field. The contract keeps the full 1,952 B key in 61 storage words. The mode 2 (pq-only) account that the reveal produces spends and rotates with the PQ signature alone.

Gas per flow. Lab, not a performance claim: a deterministic count of one in-memory transaction (relayer to account) at the base of this change, including 21,000 base gas and calldata; the 0x0113 charge is the devnet placeholder (9,000 plus 6 per 32-byte word of message), not a chosen price. Storing a key is the cost of the contract design (61 new `SSTORE`s), not of the scheme.

| Flow | Gas |
| --- | ---: |
| register: ECDSA owner sets the PQ key (5,327 B calldata, 61 new words) | 1,794,735 |
| spend, hybrid (ECDSA and ML-DSA-65) | 414,785 |
| mode 3 rotate, hybrid (current PQ, new PQ, ECDSA; 61 words overwritten) | 950,692 |
| dormant write, first (ECDSA only, one 32 B record) | 80,742 |
| dormant write, same `C` again (no-op) | 43,644 |
| dormant write, different `C` (sets `contested_at`) | 65,812 |
| reveal and recovery with the committed key (PQ only, 61 new words) | 1,769,631 |
| spend, pq-only (ML-DSA-65 alone) | 403,422 |
| mode 3 rotate, pq-only (current PQ and new PQ) | 939,871 |

Not established: the contract is lab code, not audited; the precompile gas is a placeholder; the native type `0x50` path (registry, admission, address rule) is not exercised; the BIP-39 seed derivation of the backup key is covered only as a lab rule with vectors in `pqkey` ([../key-tooling.md](../key-tooling.md) section 1), not as a production wallet rule and not in the contract flows.

A second, smaller prototype of the same rules, with no precompile and the Bogota rules, keeps the record in a contract account and is described in [Lab result](#lab-result-plain-evm-contract-account) below.

## 8. Left for the owner

1. Approval of option (b) and of the one-per-family rule: **decided** (delegated, 7 Dec 2026).
2. The cutoff height rule and who sets it: the setter follows the emergency-trigger authority decision. Not chosen here.
3. Whether v1 stays permanent-only: **decided** (delegated, 7 Dec 2026): permanent-only. **Superseded in part, proposed, owner to confirm:** replacement and removal exist only through the delayed path of section 3a; the 30-day delay is the owner's estimate and stays open.
4. The EIP-7932 byte mapping, once the EIP is final.
5. Rule for a forged first record, with the cost of each option (logic from the text, not run):
   - F-a: A cutoff fixed in advance, as a snapshot height. It needs no fork row at that height and bounds the window. A forger that is capable before that height still gets a counted record. **Not chosen**; item 2 stays "set by the owner".
   - F-b: Accept a write only at nonce 0. **Rejected by the owner.** Nonce 0 does not show that only the owner knows the key: it can be exposed by `personal_sign`, EIP-712, permits or another chain ([../threat-model.md](../threat-model.md) section 5). It also bars every owner who has sent a transaction, and those are the exposed accounts that need the record.
   - F-c: A valid S1 seed proof prevails over a record. **Chosen by the owner**, before and after the reveal, with no classical account needed (the ERC-8810 recommendation "let valid seed proofs prevail", not verified by us). It does not help owners with no seed, and S1 is no-go for a prototype now. The forged first record stays unprotected for those owners.

## 9. Registry rules, Solana comparison, deposit, cost and a Keccak-f precompile (research only)

Research only, like the rest of this file: no code, no consensus rule, no fork row. Nothing in this section is chosen. Every outside figure is quoted as theirs and **not verified by us**. Every figure of ours is a lab row of an existing note or marked arithmetic.

### 9.1 The three registry rules, mapped to the rules above

| Registry rule (plain statement) | Existing rule | What is added |
| --- | --- | --- |
| 1. The registry accepts a commitment from any account. | Section 3, rule 3 (the account's own secp256k1 signature) with rule 4 (one per family). | Nothing. Any account that can sign with secp256k1 may write; no allow-list, no role. A write made through an EIP-7702 delegate may not (rule 3); an owner who signs the write directly with the account's own secp256k1 key is not excluded by it. |
| 2. The registry defines how a commitment is replaced. | Section 3, rules 5 and 6, and section 3a. | Replacement and removal by ECDSA take effect only after a delay (section 3a, 30 days, the owner's estimate), and a PQ signature under the current commitment cancels them; after the freeze a change needs that PQ signature. Until then the first `C` stays and a different later write only sets `contested_at`. |
| 3. The registry freezes ECDSA-authorised changes on break evidence. | Section 3, rule 5 and the cutoff rule; tier 2 of the tiered response in [governance-activation.md](governance-activation.md) section 5a. | Section 3a rules 2 to 4, and the wording line below. |

**Freeze wording (proposed, not chosen).** From the cutoff block (the block at which break evidence was accepted, see the cutoff rule in section 3), a record write, replacement or removal authorised by secp256k1 alone no longer counts, and a pending one is cancelled (section 3a): it neither creates a record that counts for the emergency rule nor changes `C` or `contested_at` in a way the rule reads. Writes before the cutoff keep the meaning of rule 5. Tier 0 and tier 1 of the tiered response never freeze anything and never change which writes are valid; only tier 2 does, with the cutoff set by whoever sets it under the open decision of section 8, item 2. The cost of the wording: an owner who has not written a record by the cutoff cannot write one afterwards with ECDSA, and the forged-first-record gap of section 3 is unchanged.

### 9.2 Comparison with the Solana PQ Key Registry

Source (theirs, not verified by us): Anza blog, 3 Dec 2026, <https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era>. As relayed to us: a wallet registers a 32-byte Merkle root of PQ keys derived from its seed, with a refundable deposit of about 0.0014 SOL, and switches to those keys only after a break. We have not checked the registry design beyond this summary, and it is a plan, not a shipped program.

| Point | Solana, as quoted (not verified by us) | This file |
| --- | --- | --- |
| Stored value | 32-byte Merkle root over seed-derived keys | option (b): one 32 B hash per family; option (c) below: one 32 B root |
| Who writes | the wallet | any account, section 9.1 rule 1 |
| Deposit | refundable, about 0.0014 SOL | open, section 9.3 |
| Switch | after a break | reveal under section 3 |

**Option (c) re-evaluated (arithmetic; no choice made).** Section 2 rejected (c) for v1 because it needs a leaf format and a path rule. Here is the cost of both, so the owner can re-open it.

- Leaf format (one possible form, not chosen): `leaf = keccak256(0x00 || alg_id || pk)`, with `alg_id` the two-byte id. A leaf is 32 B. The internal node is `keccak256(0x01 || left || right)`, a 65 B input. The prefix bytes keep a leaf from reading as a node.
- Path bytes at reveal: depth `d = ceil(log2 n)` for `n` leaves, path `32 x d` bytes, plus the leaf index (1 B for `n` up to 256). The reveal already carries `pk`; the path is extra.

| Leaves `n` | Depth | Path bytes | Path plus 1 B index |
| ---: | ---: | ---: | ---: |
| 2 | 1 | 32 | 33 |
| 3 or 4 | 2 | 64 | 65 |
| 8 | 3 | 96 | 97 |
| 16 | 4 | 128 | 129 |

The ids of section 5 that can be recorded are `0x0002`, `0x0003` and `0x0004`, but option (b) keeps one record per family and `0x0002` and `0x0003` share a family (section 3, rule 4), so (b) stores at most 2 records. A root under (c) could commit to all three keys, `n = 3`, depth 2, path 64 B (65 B with the index). Against option (b) at two families the trade is: stored bytes per account `32 x 2 = 64` for (b), `32` for (c), a saving of 32 B, while (c) also commits to one more key; reveal bytes `+64` for (c) over (b). Under (c) one write fixes all keys at once, so a later family cannot be added without a replacement, which section 3 rule 6 allows only through the delayed path of section 3a (under the permanent-only baseline it is not allowed); under (b) a family is a new record. Rule 5 (first write final) would apply to one root instead of one record per family.

### 9.3 Deposit options (owner decision D-27, not chosen)

| Option | What it is | For | Against |
| --- | --- | --- | --- |
| None | a record costs gas only | simplest; no refund path to specify | no price on state growth beyond the gas of the write; nothing discourages bulk records |
| Refundable deposit | a held amount, returned on removal (the Solana plan as quoted, not verified by us) | prices state; returned if the owner leaves | needs a removal rule, which exists only as the delayed removal of section 3a (the refund waits for the delay, and after the freeze removal needs a PQ signature); needs a unit and an amount; a refund path to specify and test |
| Rent | a periodic charge | state has a continuing price | a lapsed owner could lose the record at the worst time; needs a schedule and an owner of the account that pays; the heaviest consensus change |

No option is chosen and no amount is proposed. **D-27 stays an open owner decision.**

### 9.4 Cost per registration and state per million accounts

Bytes (arithmetic): the write adds a 32 B commitment to a normal ECDSA transaction (section 6). Calldata for 32 B is at most `32 x 68 = 2,176` gas while XDC keeps its pre-Prague calldata price of 68 gas per non-zero byte (see the lab note [lab-results-2026-12-06-pqsb.md](../lab-results-2026-12-06-pqsb.md), reading after the EVM vault table), and at most `32 x 16 = 512` with the standard price of 16.

Gas (existing lab rows of section 7.1, lab, not a performance claim; one record per transaction): first write 80,742; same `C` again 43,644; different `C` 65,812. Writing one record per family for the two families of section 3 is `2 x 80,742 = 161,484` (arithmetic, two separate transactions, no sharing of the 21,000 base); a single root under (c) is one write, 80,742 if it has the same shape as the lab record (not measured).

State per million accounts (arithmetic: 32 B x families x 1e6):

| Families recorded | Bytes | Decimal MB |
| ---: | ---: | ---: |
| 1 | 32,000,000 | 32 |
| 2 | 64,000,000 | 64 |

Option (b) at its two families is the 2-family row; option (c) is the 1-family row for any number of keys. The `contested_at` marker, the key of the record, trie node overhead and account-level fields are **not computed**: the marker width is not fixed and the trie overhead depends on the client.

### 9.5 Keccak-f permutation precompile evaluation (no recommendation)

Source (theirs, not verified by us): SIMD-0579, as relayed in the issue that asked for this note: 24 rounds at 130 compute units against about 12,000 in the Solana BPF virtual machine, and a statement that it halves the cost of PQ signatures on chain. We have not read the SIMD text; a compute unit is not an EVM gas unit and the two are not compared. On their numbers the ratio is `12,000 / 130 = 92.3` (arithmetic).

The EVM already has `KECCAK256` at `30 + 6 x words` gas, with a word of 32 bytes (arithmetic from that schedule; memory expansion and the stack operations around it are not counted). Keccak-256 absorbs 136 B per permutation, and padding adds at least one byte, so an input of up to 135 B takes one permutation and 136 to 271 B take two.

| Input | Words | Opcode gas | Permutations | Gas per permutation |
| ---: | ---: | ---: | ---: | ---: |
| 32 B | 1 | 36 | 1 | 36 |
| 64 B | 2 | 42 | 1 | 42 |
| 135 B | 5 | 60 | 1 | 60 |
| 2,144 B | 67 | 432 | 16 | 27 |

Existing lab rows to set beside it:

- W-OTS vault ([lab-results-2026-12-06-pqsb.md](../lab-results-2026-12-06-pqsb.md), lab, not a performance claim): tx gas median 248,290 on XDC mainnet rules and 135,346 with the Prague row at 0. The same table gives mean calldata gas over the 200 spends, for the whole 2,240 B of vault calldata (not the 2,144 B signature alone): 148,116 and 35,052. These are means beside medians, not parts of one transaction. Arithmetic bound for the hashing alone, from the vault code in `labs/pq/src/evm_wots.rs`: a chain step hashes a 64 B input (42 gas), so at most 67 chains x 15 steps = 1,005 steps is 42,210; the 160 B message digest is 60; the 2,144 B hash of the chain ends is 432; total at most 42,702 gas in `KECCAK256`. This is a bound from the schedule, not a measurement of the vault.
- leanSPHINCS EVM verifier ([lab-results-2026-12-06-leansphincs.md](../lab-results-2026-12-06-leansphincs.md), lab, not a performance claim): 138,746 gas for one warm call of a third-party contract. The share of it spent in `KECCAK256` is not measured here.

What a permutation precompile would change: the price of each Keccak-f call in contract code, and the ability to run the SHA-3 sponge variants. `KECCAK256` computes only padded Keccak-256. SHAKE128 and SHAKE256, which ML-DSA uses for expansion and hashing, differ in rate, padding byte and output length, so they cannot be built from the opcode; a permutation primitive would let a contract assemble them. Keccak-256 chains (W-OTS, leanXMSS, leanSPHINCS) already use the opcode.

What it would not change: the calldata bytes and gas of a signature (the mean calldata gas of the W-OTS rows above), signature and key sizes, state per account, the registry rules of this file, or the need for a fork row to add it. It sets no gas price here, and no price is proposed. No recommendation is made on whether to add it.

## Lab result (plain-EVM contract account)

One line, lab only: a plain-EVM contract account that stores the commitment per family under the section 3 rules (first write final, `contested_at`, chain id in the digest, owner's own secp256k1 signature only, no replacement) passes the fourteen Bogota in-memory cases, including the rotation and the recovery flow, with the reveal checked by the lab leanSPHINCS EVM verifier: result **pass**, with the gas, the host and what it does not show in [../../../labs/pq/testdata/dormant-backup/README.md](../../../labs/pq/testdata/dormant-backup/README.md). This is a prototype in a contract, not the protocol record, and the algorithm ids in it are lab labels. The kill date for this prototype line is 31 Jan 2027.
