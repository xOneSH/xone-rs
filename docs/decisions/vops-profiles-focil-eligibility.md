# Decision record: VOPS profiles for FOCIL eligibility (EIP-8369)

Date: 13 Dec 2026. Status: accepted (reviewed 13 Dec 2026).

## Decision

1. Ship the classifier in two code changes: the `vops` module with its vectors and no wiring, then the config key with the
   filter in `engine_getInclusionListV1`. Nothing else is built now.
2. The key is `engine.vops-profiles` (node config) with the matching `--engine.vops-profiles` flag, off by default.
   It is devnet-only: the node refuses to start with it set on Ethereum mainnet, Sepolia, Hoodi or any
   XDC chain id, and a test holds that.
3. The config and `services/rpc.rs` wiring is RPC and config work. Nothing in `xone-evm`, `xone-executor`,
   payload validation or block building changes.
4. An EIP-4844 transaction is a negative vector: not eligible under either profile.
5. Blocked, and why (kept out of the code until each clears): Profile 2 eligibility and omission
   replay (needs EIP-8250 keyed nonces, EIP-8272 recent roots and the EIP-7805 extension); rejecting a
   payload for an unjustified omission (consensus-visible, FOCIL is Declined for Hegota); the ePBS
   interplay (EIP-7732); and EIP-8250 and EIP-8272 themselves (not implemented, outside devnet-0).
   The EIP-8369 text pin is recorded by the conformance owner, not in this change.

## Context

EIP-8369 describes two validity-only partial statelessness (VOPS) profiles that decide which
transactions a FOCIL inclusion list can enforce. Profile 1 covers legacy, EIP-2930, EIP-1559 and
EIP-7702 transactions and keeps the end-of-payload omission check of EIP-7805. Profile 2 covers
EIP-8141 frame transactions that stay inside a fixed account-abstraction VOPS surface and checks
omission at a builder-claimed index. EIP-4844 transactions, and frame transactions that carry
blobs, are outside both profiles. The EIP is **Informational** and marked Draft; it defines no
binding rule. Binding rules, constants, encodings and test vectors are left to a future Standards
Track extension of EIP-7805 (the EIP's own text). Its `Requires` list is EIP-1559, 2718, 2930, 3607,
4844, 7702, 7732, 7805, 7843, 7928, 8141, 8250 and 8272.

## Dependency on EIP-7805 and its status

- EIP-8081 (Hegota meta) lists EIP-7805 under **Declined for Inclusion** and EIP-8369 under
  **Proposed for Inclusion**. The ACDC call of 10 Dec 2026 moved FOCIL to Declined and scheduled
  EIP-8483 in its place.
- The Heze consensus specs no longer carry EIP-7805 (consensus-specs, "Remove EIP-7805 from
  Heze", merged 4 Dec 2026). The hegota-devnet-0 spec lists FOCIL as out of scope, and EIP-8250
  and EIP-8272 as out of scope for the EL.
- Result: no scheduled fork or pinned devnet enforces FOCIL, so nothing enforces EIP-8369.
  Profile 2 also needs EIP-8250 (keyed nonces) and EIP-8272 (recent roots), which xOneRS does not
  implement: `nonce_keys` is parsed and reserved empty.

## What xOneRS already has

- `crates/xone-rpc/src/focil.rs`: `build`, `decode`, `satisfied`, `skipped`, `retain`, the size caps. It
  follows the EIP-7805 execution-layer text. `skipped` already drops blob (type 3) and frame
  (type 6) transactions, so today the list is effectively Profile 1 without an explicit
  fee or sender-code check.
- `crates/xone-rpc/src/engine.rs`: `engine_getInclusionListV1` (`get_inclusion_list`),
  `engine_newPayloadV6` with `inclusionList` (`parse_il`), `PayloadStatusV2.inclusionListSatisfied`
  (`il_satisfied`), `PayloadAttributesV5.inclusionListTransactions`. These are offered only when
  `bogotaTime` is scheduled (`BOGOTA`, `capabilities_at`), and `engine_getInclusionListV1` also needs
  Ethereum rules and Bogota on by the clock.
- `crates/xone-node/src/services/rpc.rs`: `include_listed` appends listed transactions to a built payload.
- Frame-transaction validation prefix checks and `MAX_VERIFY_GAS` (the public-mempool limit):
  `crates/xone-builder/src/txpool/frame.rs`.
- Nothing mentions EIP-8369 or VOPS. No fixtures exist upstream for it.

## Options

1. **Do nothing** until a fork schedules FOCIL. No risk, no learning.
2. **Classifier only, behind a devnet-only key** (recommended). Add a pure predicate that sorts a
   transaction into Profile 1, a Profile 2 candidate, or outside, plus docs and vectors. No change
   to payload validity, block building order, or execution.
3. **Full eligibility and omission replay.** Needs the extension, EIP-8250, EIP-8272 and a claimed-index
   encoding that do not exist. Not buildable now.

## What ships behind a devnet-only key

Key: `engine.vops-profiles` (bool, default off), with the flag `--engine.vops-profiles`. It follows the dotted, lower-case, dashed
node-config keys that gate devnet-only behaviour (`net.eth-tx-sender-announce`,
`debug.engine.skip-fcu`), so it is read in `crates/xone-node/src/config.rs` and
`config_values.rs`, and the node refuses to start when it is set on Ethereum mainnet, Sepolia, Hoodi or any
XDC chain id. It has no effect unless `bogotaTime` is scheduled. A genesis key such as `proofFramesTime` would reach the chain spec and
fork-ID code, which this decision does not need to touch.

- `vops` module next to `focil.rs`: stateless classification from the transaction alone (type,
  empty `blob_versioned_hashes`, frame prefix shape, no atomic batch in the prefix, no VERIFY
  frame after it, VERIFY budget against a configurable candidate cap).
- Profile 1 check against the sender's nonce, balance and code class (EOA or an EIP-7702
  delegation), plus `fee_valid`. A full node reads this from its own state, so no separate
  partial-state store is built.
- Use in `get_inclusion_list` to filter the offered list. With the key off, behaviour is identical to today.
- Vectors per type: legacy, 2930, 1559 and 7702 eligible; 4844 and blob-carrying frame
  transactions **not** eligible (the tracker lists 4844 as a vector; the EIP excludes it); frame
  shapes accepted and rejected; a status row in `docs/spec/eip-status.md`.

## What is blocked, and on what

- **Profile 2 stateful eligibility and omission replay**: EIP-8250 and EIP-8272 (not implemented,
  not in devnet-0), the Standards Track extension of EIP-7805 (claimed-index encoding and
  commitment, transaction identity, access matrix, replay rules), and final values for
  `AA_VOPS_SLOT_COUNT` and the VERIFY caps (pending benchmarks).
- **Anything consensus-visible** (rejecting a payload for an unjustified omission): FOCIL is Declined for
  Hegota and has no scheduled fork.
- **ePBS interplay**: the EIP says omission checks must move to a post-reveal duty or Profile 2
  stays off under EIP-7732. xOneRS's ePBS work is still open.
- **A paired consensus client**: the devnet-0 engine-API item is blocked until a paired run shows
  which method versions it sends.

## Pre-fork and post-fork split (Hoodi fork 16 Dec 2026, 00:42 IST)

| Crate | Change | When |
| --- | --- | --- |
| docs | this record, status row, vectors README | before the fork |
| `xone-rpc` | `vops` classifier, hook in `get_inclusion_list`, tests | before the fork |
| `xone-node` | config key and its refusal, wiring in `services/rpc.rs` | before the fork |
| p2p (`xone-net`, pool) | none planned | n/a |
| `xone-evm`, `xone-executor` | none planned; any Profile 2 replay would live here | after the fork, and only once unblocked |

## Proposed PR sequence

1. This record, plus the status rows (docs only).
2. `vops` classifier with Profile 1 and the stateless Profile 2 candidate checks, vectors (EIP-4844 and a
   blob-carrying frame transaction negative), no wiring.
3. Config key and flag, the start-up refusal with its test, and the filter in `engine_getInclusionListV1`,
   off by default, with an off-equals-today test.
4. Revisit stateful Profile 2 only after EIP-8250, EIP-8272 and the extension are scheduled.

## Open questions

- Settled by the decision above: ship the classifier, use a node-config key, record the pin elsewhere.
Still open:

- The pin for the EIP-8369 text: `focil.rs` follows a recorded EIP-7805 text and EIP-8369 needs its own, added by the conformance owner.
- Candidate constants (`MAX_VERIFY_GAS_PER_IL = 2**20`, `AA_VOPS_SLOT_COUNT` 2 to 4) are the EIP's
  placeholders; take them as configuration, not as defaults.

## Sources

- https://eips.ethereum.org/EIPS/eip-8369
- https://eips.ethereum.org/EIPS/eip-7805
- https://eips.ethereum.org/EIPS/eip-8081
- https://github.com/ethereum/pm/issues/2322 (ACDC call of 10 Dec 2026)
- https://etherworld.co/ethereum-protocol-update-acdc-193/
- https://github.com/ethereum/consensus-specs/pull/5927
- https://notes.ethereum.org/@ethpandaops/hegota-devnet-0
