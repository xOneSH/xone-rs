# Ethereum-aligned network profile

Status: adopted for the next signature network, 16 Dec 2026. No chain id, no genesis, and no fork block is assigned here. It does not change a running chain and it does not launch a network. Numbers are marked the same way as in [networks-compare.md](networks-compare.md): MEASURED, SOURCE, ARITHMETIC, or UNKNOWN.

## Adopted profile

The adopted profile is XDPoS 2.0 at a 2 second block time with three layers that this repository already records for Ethereum: Hegota frame accounts on leanSPHINCS-144 with the base fee burned, consensus votes and seals as ECDSA plus the 160-bit leanXMSS profile with a full 2^32 leaf range, and ML-DSA-87 only as the EIP-8051 verify precompile. The certificate stays in the measured leanXMSS size class. SLH-DSA and ML-DSA-87 stay off the vote.

```mermaid
flowchart TD
  accounts["Accounts: Hegota0 leanSPHINCS-144, fee key burn"]
  votes["Votes and seals: ECDSA plus leanXMSS-160 from block 901"]
  precompile["Contracts: EIP-8051 ML-DSA-87 at 0x0026"]
  accounts --> profile["XDPoS 2.0, 2 second blocks, epoch 900"]
  votes --> profile
  precompile --> profile
```

## What this repository already records

| Record | What it specifies | Path |
|---|---|---|
| Hegota frame profile | `Profile::Hegota0` is the frame profile. EIP-8141 at `2a8d5a46` is the pin. Verifiers are `0x81a1` and `0x81a3`. | SOURCE: `docs/pq-ethereum/frame-profile-matrix.md`, `crates/xone-evm/src/frame.rs` |
| leanSPHINCS-144 | Public key 36 bytes, message 36 bytes, signature 5,646 bytes. Hegota devnet-0 runs this set. The frame verifier gas recorded for it is 21,200. | SOURCE: `docs/pq/leansphincs-160-profile.md`, `docs/pq/verify-gas-bench-2026-12-15.md` |
| leanSPHINCS-160 | Public key 40, signature 6,772. The file says EIP-8141 at `2a8d5a46` still pins the 144-bit sizes, and that no built-in network selects 160. | SOURCE: `docs/pq/leansphincs-160-profile.md` |
| EIP-8051 ML-DSA-87 | Address `0x0026`, input of 7,251 bytes (`msg` 32, signature 4,627, public key 2,592), output one word, gas 30,000 from `pqFixedVerifyBlock`. Category 5. | SOURCE: `docs/pq/precompile-devnet.md`, `docs/pq/scheme-registry.md` |
| leanXMSS for consensus material | pq-devnet-2 signatures are leanXMSS. EIP-8483 devnet-0 validator calldata carries a 1,894-byte proof. The 160-bit proof (2,264 bytes) is not in that EIP text yet. | SOURCE: `docs/pq-ethereum/pq-devnet-2-gaps.md`, `docs/pq-ethereum/eip-8483-next-layout.md` |
| 160-bit leanXMSS parameters | n = 20, one tree of 2^32 leaves, public key 40 bytes, signature 2,264 bytes, context `leanXMSS:h32w4T160`. | SOURCE: `docs/pq/algorithm-ids.md` |
| Hybrid AND rule | Both the ECDSA part and the post-quantum part must verify. `pqOnly` is refused. Aggregate `none` is the only accepted aggregate name. | SOURCE: `docs/pq/hybrid.md`, `docs/pq/policy.md` |
| Fee key | `xdcFrameFeeRule` value `burn` burns the base fee and credits the priority fee to the coinbase. Value `coinbase` credits the whole fee except the blob fee to the coinbase owner. | SOURCE: `labs/pq/signet/README.md`, `crates/xone-evm/src/frame_exec.rs` |

## The profile

| Field | Value | Why this value |
|---|---|---|
| Consensus | XDPoS 2.0, period 2, epoch 900 | SOURCE: `period` and `epoch` in `crates/xone-chainspec/genesis/qnet.json`. MEASURED pace: 30 blocks in 60 seconds on the chains in [networks-compare.md](networks-compare.md). |
| Consensus pair | ECDSA + leanXMSS 160-bit, hybrid, aggregate `none` | Ethereum's consensus notes in this repo use leanXMSS. The 160-bit set is the parameter set `docs/pq/algorithm-ids.md` records for a 2^32 lifetime. Aggregate stays `none` because `docs/pq/policy.md` accepts only that name and `docs/pq/scheme-registry.md` says no aggregate backend ships. |
| When the pair starts | First V2 seal, block 901, the same shape as chains 5052 and 5053 | MEASURED on 5052: seal 1,959 bytes at block 901 (2026-12-13T19:31:46Z). A later switch at 2,700 or 3,600 is the ML-DSA devnet shape. Block 3600 does not change signature lengths on 5051 or on 5056 to 5059 (MEASURED). |
| Leaf range | Every leaf index of the 2^32 tree, one key per validator | SOURCE: `docs/pq/5060-relaunch-2026-12-15.md` records a 2^32 lifetime as the target, and records that a 1,200,000-leaf key lasts about 9 days at 2 second rounds (ARITHMETIC in that file: 1,200,000 / 3 leaves per round). Chain 5052 was started with 1,200,000 leaves (SOURCE: `labs/pq/signet/README.md`). |
| Accounts | EIP-8141 frame transactions, Hegota0, leanSPHINCS-144, verifier `0x81a3` | This is the set the Hegota pin uses. The 160-bit account set stays off until EIP-8141 names it (SOURCE: `docs/pq/leansphincs-160-profile.md`). |
| Fee | `xdcFrameFeeRule` = `burn` | The burn rule is the Ethereum base-fee rule recorded for chain 5054. Chain 5055's `coinbase` value credits the whole fee to the coinbase owner. |
| ML-DSA-87 | Precompile `0x0026` from a `pqFixedVerifyBlock` at or after `pqTxBlock` | EIP-8051's verify address. It is a contract verify, not a vote. MEASURED: none of chains 5056 to 5059 sets `pqFixedVerifyBlock`, and `eth_getPqPrecompiles` does not list `0x0026`. |
| Backup vote switch | Unset | Chain 5058 sets `pqBackupSwitchBlock` 5400. MEASURED: 9,923 seconds between blocks 5399 and 5400, then QC items of 7,953 bytes and a head block of 27,827 bytes at 3 signatures. |
| `pqOnly` | Null | SOURCE: `docs/pq/policy.md` refuses a `pqOnly` height until that stage is decided. Every running head in the comparison still has a 65-byte ECDSA prefix on the seal. |

## Header size to expect

Chain 5052's head on 16 Dec 2026 is the measured 144-bit shape: block 118,017 at 12:36:03Z, size 8,430, extraData 5,946, seal 1,959, three QC items of 1,959 (MEASURED). Overhead inside that extraData is 5,946 − 3 × 1,959 = 69 bytes (ARITHMETIC).

The 160-bit signature is 2,264 bytes (SOURCE: `docs/pq/algorithm-ids.md`). The hybrid item is 65 + 2,264 = 2,329 (ARITHMETIC). Three items plus the same 69-byte overhead give extraData of 7,056 bytes (ARITHMETIC). The seal is 2,329. Against the 5052 head, the seal grows by 370 bytes and the extraData grows by 1,110 bytes, so the empty block grows by 1,480 bytes, to 9,910 (ARITHMETIC). No chain in the nine has a 2,329-byte seal. The 9,910-byte figure stays ARITHMETIC until a block with that seal is read.

At the 2 second target that is 9,910 × 43,200 = 428,112,000 bytes per day of empty blocks (ARITHMETIC). The same arithmetic on the measured heads is in [networks-compare.md](networks-compare.md): 364,176,000 for 5052, 608,688,000 for ML-DSA-65 at 3 signatures, 836,438,400 for ML-DSA-87 at 3 signatures, and 1,484,006,400 for chain 5051 at 9 signatures.

Chain 5051 shows that the certificate grows with the signer count. A 160-bit item of 2,329 bytes at the 13-signature sample (chain 5051 block 81,000) would be 13 × 2,329 = 30,277 signature bytes before overhead (ARITHMETIC). That block was not produced. The profile should publish the signer-count cap it will actually run, because the nine-chain reads already show 3, 4, 5, 7, 9, 11, and 13 signatures on chain 5051.

## Verify cost to cite

From `docs/pq/verify-gas-bench-2026-12-15.md`, box p50, 15 Dec 2026, not re-run here:

| Piece | p50 on that box | Gas figure in that file |
|---|---|---|
| leanXMSS-160 verify | 25,467 / 25,582 / 25,559 ns | 3,000 proposed. Consensus signatures have no precompile price there. |
| leanSPHINCS-144 frame verifier | 57,154 / 55,940 / 56,083 ns | Native proposal 5,000. The frame price stays 21,200. |
| ML-DSA-87 | about 340 µs in `docs/pq/precompile-lab.md` section 10 | 30,000 from `pqFixedVerifyBlock`, 24,000 before it. |

A Falcon-512 verify time is UNKNOWN in that bench. This profile does not use Falcon-512.

## What each running chain contributes, and what this profile leaves aside

| Chain | Take | Leave aside |
|---|---|---|
| 5054 | Frame accounts and fee key `burn`. Head size 847 bytes shows the ECDSA certificate cost (MEASURED). | ECDSA votes and seals for the life of the chain. |
| 5055 | The fee-key control. Same consensus bytes as 5054 (MEASURED). | Fee credited to the coinbase owner. |
| 5052 | Hybrid leanXMSS from block 901, measured seal 1,959. | The 144-bit parameters and the 1,200,000-leaf key. |
| 5053 | Evidence that a 731-byte seal runs at the same pace (MEASURED, head 118,054). | Falcon-512: category 1, FIPS 206 not final (SOURCE: `docs/pq/algorithm-ids.md`), and the policy loader refuses the pair (SOURCE: `crates/xone-chainspec/tests/pq_profile.rs`). |
| 5051 | A long ML-DSA-65 run, and the signer-count samples from 3 to 13 signatures. | ML-DSA-65 on every vote, and no `pqTxBlock`. |
| 5056 | `pqTxBlock` 1802 and a category-2 account scheme beside an ML-DSA-65 certificate. | ML-DSA-44 under a category-3 minimum (SOURCE: `docs/pq/policy.md` refuses it at `minCategory` 3). |
| 5057 | The measured category-5 seal, 4,692 bytes, which is the EIP-8051 algorithm. | Putting that algorithm on the certificate. Head size 19,362 at 3 signatures (MEASURED). |
| 5058 | A measured backup layout, 7,953-byte QC items from block 5401, seal still 3,374. | The backup switch. The 9,923 second pause is on block 5400. |
| 5059 | The scheme table can name every SLH-DSA set on accounts while the certificate stays ML-DSA-65 (head matches 5056, MEASURED). | Category 1 account signatures up to 49,856 bytes as a default (SOURCE: `docs/pq/scheme-registry.md`). |

## Sync

The certificate is inside `extraData` (SOURCE: `crates/xone-primitives/src/v2.rs`). A node that syncs headers downloads the sizes in the table above on every block. Chain 5051 syncs in full mode, and snap sync stays refused until snap can anchor on the hybrid certificates (SOURCE: `docs/cli/flags.md`). Whether snap can anchor on a leanXMSS profile certificate is UNKNOWN. A sidecar stays the separate note in `docs/pq/proposals/qc-sidecar-pruning.md`.

On 16 Dec 2026 the public endpoints for 5052 to 5059 were producing blocks, and two URLs returned the same hash at one past height for each of those chains ([networks-compare.md](networks-compare.md)). `https://5051.xone.sh` returned HTTP 502. Agreement of a fixed set of six nodes was not measured.

## Open before any launch

| Item | State |
|---|---|
| A public chain with a 2,329-byte seal | UNKNOWN. The 9,910-byte block is ARITHMETIC. |
| Live fee-burn balance on a frame transaction | UNKNOWN. The 16 Dec sample had no type `0x06` transaction. |
| `bogotaTime` on 5054 and 5055 | SOURCE says 4,000 seconds after start. The live timestamp is UNKNOWN from `XDPoS_getConfig`. |
| EIP-8483 proof length | The devnet-0 text still carries a 1,894-byte proof (SOURCE: `docs/pq-ethereum/eip-8483-next-layout.md`). This profile's vote signature is 2,264 bytes. The registration proof and the vote signature need one written mapping before a validator key is registered under EIP-8483. |
| Key-build duration for a full 2^32 leaf range | SOURCE estimates are in `docs/pq/5060-relaunch-2026-12-15.md` and `docs/pq/leanxmss160-parallel-keygen-2026-12-15.md`. They were not re-run for this note. |
| Producer-class verify times | The bench file says its hosts are shared and are not a gas schedule. |
| Six-node agreement at one height | UNKNOWN from the public read. |

## Decision

Adopted on 16 Dec 2026 for the next signature network.

The profile is XDPoS 2.0, 2 second blocks, epoch 900. Accounts are Hegota0 leanSPHINCS-144 frame accounts, verifier `0x81a3`. The fee key is `xdcFrameFeeRule` = `burn`. Votes and seals are ECDSA plus leanXMSS-160 from block 901, hybrid, aggregate `none`, over the full 2^32 leaf range. ML-DSA-87 is only the EIP-8051 verify precompile at `0x0026`, behind `pqFixedVerifyBlock`. The backup vote switch is unset. `pqOnly` is null.

Falcon-512, ML-DSA-87 votes, and the SLH-DSA backup vote stay on the chains that already measure them. This profile drops the Falcon-512 vote lane and reserves id `0x0009` for the existing 5053 devnet.

No chain id, no genesis, and no fork block is assigned. This page does not launch a network. The MEASURED, SOURCE, ARITHMETIC, and UNKNOWN marks above are unchanged.
