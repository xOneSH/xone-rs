# EIP status rows

One row per audited EIP that had no code mention or recorded decision. This file is written by hand
(the other two files in this directory are generated). Status is the `status:` line of
`EIPS/eip-<n>.md` on `ethereum/EIPs` `master`, read 12 Dec 2026. Re-read it at each fork scoping call
and update the row.

States: **shipped** (code present and the fork's official fixtures pass), **tracked**, **not now**
(with the reason and the trigger), **not for the execution client**.

Proof for a shipped row is by path, not pasted. `conformance/eest/baseline.json` records pass counts
per fork directory of the pinned fixtures (`conformance/eest/PIN`, `tests@v21.0.3`) with an empty
allow list. It does not record a count per EIP, so a shipped row means "the fork's fixture set, which
holds that EIP's tests, passes".

| EIP | Status in `ethereum/EIPs` | Fork | xOneRS state | Owner (role) |
| --- | --- | --- | --- | --- |
| 196 BN254 add and mul precompiles | Final | Byzantium | **shipped.** Code: `crates/xone-evm/src/evm2_precompiles.rs` (arkworks BN254, header comment), `crates/xone-rpc/src/eth.rs` (`BN254_ADD` at 0x06). Fixtures: `state_tests/byzantium` and `blockchain_tests/byzantium` in `conformance/eest/baseline.json`. | EVM maintainer |
| 3298 Remove storage-clear refund and refund cap | Draft (text `6dac5e74`) | devnet row `eip3298Time` (Considered for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **tracked, devnet row only.** Code: the genesis row `eip3298Time` (`crates/xone-chainspec/src/ethereum.rs`, `eip3298_time`; refused on chain ids 1, 11155111, 17000, 560048, 50 and 51, without `amsterdamTime`, or before it) sets `XdcRules::eip3298` (`crates/xone-evm/src/spec.rs`): the SSTORE storage-clear refund is priced at 0 on both engines (`gas.rs`, `evm2_engine.rs`), the refund quotient is 1 (no cap) and the frame transaction settlement applies the counter uncapped (`frame_exec.rs`). Tests: `the_eip3298_row_drops_the_clear_refund_and_the_cap`, `eip3298_drops_the_clear_refund_and_the_cap_on_both_engines` (`crates/xone-evm/tests/evm2_xdc.rs`), `the_eip3298_row_is_an_ethereum_devnet_row_only`. No built-in network or shipped genesis sets the row. Open: EEST fixtures for it do not exist yet; `hegota-devnet-0` lists it out of scope. | EVM maintainer |
| 5656 MCOPY | Final | Cancun | **shipped.** Code: `crates/xone-executor/src/trace.rs` (MCOPY gas in the tracer); the opcode itself comes from the EVM backend selected for the Cancun rule set (`crates/xone-evm/src/evm2_engine.rs`). Boundary check: `docs/ops/devnet.md` (MCOPY invalid at the block before Cancun, runs at it). Fixtures: `state_tests/cancun` and `blockchain_tests/cancun`. | EVM maintainer |
| 5920 PAY opcode | Draft (text `5bd4adfc`) | none (Considered for Inclusion in EIP-8081) | **not now.** No code. `PAY` (`0xfc`) moves value to an address without calling it; static frames halt; cold or warm account price plus the new-account and value charges. Not in the hegota-devnet-0 scope. Design note: `docs/decisions/hegota-opcode-eips.md`. Trigger: a devnet scopes it or a fork schedules it; then a devnet-only genesis key of its own (not `bogotaTime`) on both engines. | EVM maintainer |
| 6404 SSZ transactions | Draft | none | **not now.** Unlisted in the Glamsterdam and Hegota lists; companion EIP-7807 is declined. Trigger: a fork schedules it. Decision record: `docs/decisions/eip-6404-not-now.md`. | EVM maintainer |
| 7547 Inclusion lists (old) | Stagnant | none | **not now.** Replaced by EIP-7805, whose inclusion-list check is in `crates/xone-node/src/services/rpc.rs`. EIP-7805 is Draft; its Engine checks are tracked as the fork-specific FOCIL Engine work. | Engine API maintainer |
| 7549 Move committee index outside attestation | Final | Electra (consensus layer) | **not for the execution client.** It changes the consensus-layer `Attestation` container only. | none (paired consensus client) |
| 7636 Extension of EIP-778 for "client" ENR entry | Withdrawn at `ethereum/EIPs` `637db1d1` ("Lack of use and conflicts with some client developers regarding its practicality"; read 13 Dec 2026) | none (node record entry, no hard fork) | **shipped, opt-in.** Off by default because the EIP is Withdrawn. With `--p2p.client-enr` (config `[p2p] client_enr`) an Ethereum-rules node puts `client = ["xone", <crate version>]` in its discv4 record (`encode_local_enr` in `crates/xone-net/src/discv4.rs`) and its discv5 record (`start_discv5` in `crates/xone-node/src/services/net.rs`); there is no build or commit element, and an XDC network sends the same records with or without the flag. Reading peers' entries is always on: `parse` in `crates/xone-net/src/enr_client.rs` takes at most 96 bytes, 3 items and 32 bytes an item, valid printable ASCII, and ignores anything else. A valid entry shows in `admin_peers` as `enrClient` (`null` when none) and is counted in `xone_enr_client_total{client}` by name only, one of 16 known names or `other`. The value is self-declared and nothing relies on it. Text pin: `conformance/UPSTREAM.md`. Tests: `cargo test -p xone-net enr_client`, `cargo test -p xone-net discv4`, `cargo test -p xone-node client_enr_tests`. | Networking maintainer |
| 7668 Remove bloom filters | Stagnant (text `bdf8cfbe`) | none (Considered for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **not now.** No code. The EIP removes the bloom filters from the execution block; EIP-7745 (row below) is the log-index route. The `conformance/hegota-devnet-0/notes/hegota-devnet-0-2026-12-11-1413IST.md` lists it as out of scope for `hegota-devnet-0`. Trigger: a devnet scopes it or a fork schedules it. | Consensus-rules maintainer |
| 7691 Blob throughput increase | Final | Prague | **shipped.** Blob target and max are 3/6 before Prague and 6/9 from Prague on, update fraction 5,007,716: `blob_params` in `crates/xone-consensus/src/verify/eth_header.rs` (test `blob_params_cascade_from_amsterdam`; chain `blobSchedule` read in `crates/xone-chainspec/src/eip7910.rs` takes precedence, test in `crates/xone-chainspec/src/ethereum.rs` asserts Cancun max 6, Prague max 9). Fixtures: `state_tests/prague`, `blockchain_tests/prague`, and the blob-schedule forks `blockchain_tests/bpo1`, `blockchain_tests/bpo2`. | Consensus-rules maintainer |
| 7692 EVM Object Format (EOFv1) meta | Stagnant | none | **not now.** EOFv1 is inactive on all built-in networks. EIP-7692 was dropped from Fusaka and is in no scheduled fork or the pinned Hegota devnet-0 scope. Trigger: a fork schedules it. Decision record: `docs/decisions/eofv1-not-now.md`. | EVM maintainer |
| 7701 Native account abstraction | Withdrawn ("Superseded by EIP-8141") | none | **not now.** Withdrawn, no code. The successor, EIP-8141 frame transactions, is implemented to the Bogota devnet shape (`docs/pq/frame-account.md`) and tracked separately. | Account-abstraction maintainer |
| 7706 Separate gas type for calldata (and 7999 multidimensional fees) | Stagnant (7706), Draft (7999) | none | **not now.** Unlisted in the Glamsterdam and Hegota lists. The scheduled Glamsterdam repricings are covered in their own rows. Trigger: a fork schedules either. Decision record: `docs/decisions/eip-7706-not-now.md`. | Consensus-rules maintainer |
| 7709 Read BLOCKHASH from storage and update cost | Draft (text `6a3b988b`) | devnet row `eip7709Time` (Considered for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **devnet row.** `BLOCKHASH` (`0x40`) reads slot `arg % 8191` of the EIP-2935 history contract `0x0000F90827F1C53a10cb7A02335B175320002935` for the last 256 blocks, at 20 plus the SLOAD gas (100, and 2,000 more for a cold slot), warming the slot only: the account stays cold (revm marks it cold again after its journal load; evm2 never warms it). Outside the window it pushes 0 and touches nothing. Genesis row `eip7709Time` at or after `pragueTime`, refused on Ethereum mainnet, Sepolia, Holesky, Hoodi and every XDC genesis; part of the fork id; no built-in network sets it. Code: `crates/xone-evm/src/eip7709.rs`, `evm2_eip7709.rs`; parity test `tests/evm2_eip7709.rs`. No EEST fixtures exist for it yet. The `hegota-devnet-0` notes list it as out of scope ("withdrawal requested at ACDT call 106, pending ACDE"). | EVM maintainer |
| 7742 Uncouple blob count between CL and EL | Stagnant | none | **not now.** The mechanism (the consensus layer supplies the blob target to the execution layer) is not implemented and no header or Engine field carries it. The execution client takes target, max and update fraction from the chain's own `blobSchedule` (or the Cancun and Prague values when none is set): `blob_params` in `crates/xone-consensus/src/verify/eth_header.rs`. That behaviour is what the Prague and BPO fixtures cover (see 7691). Trigger: a fork schedules it. | Consensus-rules maintainer |
| 7745 Trustless log and transaction index | Draft | none | **not now.** See the note below. | EVM maintainer |
| 7782 Reduce block latency (6 s slots) | Draft | none | **not now.** Unlisted in the Glamsterdam and Hegota lists; PQ attestations are consensus-side research. Trigger: a fork schedules it. Decision record: `docs/decisions/eip-7782-not-now.md`. | Consensus-rules maintainer |
| 7807 SSZ execution blocks | Draft | none (Declined for Inclusion in EIP-8081) | **not now.** Trigger: a fork schedules it. Decision record: `docs/decisions/eip-7807-not-now.md`. | Consensus-rules maintainer |
| 7898 Uncouple execution payload from beacon block | Stagnant | none | **not now.** It changes how the payload is delivered with the beacon block, which sits in the consensus client and the Engine API payload path, not in execution rules. Trigger: a fork schedules it, or a devnet asks for it. | Engine API maintainer |
| 7805 Fork-choice enforced Inclusion Lists (FOCIL) | Draft | none (Declined for Inclusion in EIP-8081) | **tracked.** The Engine API path (`engine_getInclusionListV1`, `engine_newPayloadV6` with `inclusionList`) is in `crates/xone-rpc/src/focil.rs` and `crates/xone-rpc/src/engine.rs`, offered only when `bogotaTime` is scheduled. The Heze consensus specs no longer carry it. No fork schedules it. | Engine API maintainer |
| 7904 Compute gas cost analysis | Last Call (deadline 1 Nov 2026) | none | **not now.** No change. See the note below. | Performance owner |
| 7907 Meter contract code size | Draft (text `b3a1f7ba`) | none (Proposed for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **not now.** No code. The EIP adds gas metering to contract code loading beyond 24 KB; it requires 170, 2929, 7702 and 7954. The `conformance/hegota-devnet-0/notes/hegota-devnet-0-2026-12-11-1413IST.md` does not list it as in scope for `hegota-devnet-0`. Trigger: a devnet scopes it or a fork schedules it. | EVM maintainer |
| 7939 CLZ opcode | Final | Osaka | **shipped.** Code: Osaka maps to the Osaka rule set in `crates/xone-evm/src/evm2_engine.rs`; the opcode comes from the EVM backend. Boundary check: `docs/ops/devnet.md` (CLZ invalid at the block before Osaka, runs at it). Fixtures: `state_tests/osaka`, `blockchain_tests/osaka`, `blockchain_tests/praguetoosakaattime15k`. | EVM maintainer |
| 7979 Call and return opcodes | Review (text `3af21509`) | none (Considered for Inclusion in EIP-8081) | **not now.** No code. `CALLDEST` (`0xbb`), `CALLSUB` (`0xbc`), `RETURNSUB` (`0xbf`) and a return stack of at most 1024 entries; JUMPDEST analysis must also mark `CALLDEST` and skip valid EIP-8024 immediates, in both engines. Scoping note: `docs/decisions/hegota-opcode-eips.md`. Trigger: a devnet scopes it or a fork schedules it. | EVM maintainer |
| 8077 eth/XX: announce transactions with nonce | Draft | none (eth protocol version, no hard fork) | **flagged, devnet only.** Local devnet version 90 behind `--net.eth-tx-sender-announce` (default off); not in `PUBLIC_VERSIONS`. Pin: ethereum/EIPs `1db69122`. See the note below. | Networking maintainer |
| 8105 Universal enshrined encrypted mempool | Draft | none | **not now.** Unlisted in the Glamsterdam and Hegota lists. Trigger: a fork schedules it. Decision record: `docs/decisions/eip-8105-not-now.md`. | Engine API maintainer |
| 8116 Replace cumulative receipt fields | Draft (text `efd69491`) | devnet row `eip8116Time` (Considered for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **tracked, devnet row only.** The RLP field stays in place. From `eip8116Time` its value is the transaction's own gas, and JSON-RPC `logIndex` is the index in that receipt; `cumulativeGasUsed` in JSON is the sum of those fields. Genesis row `eip8116Time` at or after `amsterdamTime`, refused on Ethereum mainnet, Sepolia, Holesky, Hoodi and every XDC genesis; part of the fork id; no built-in network sets it. Code: the executor stores `tx` gas instead of the running sum when `XdcRules::eip8116` (`crates/xone-executor/src/lib.rs`, `parallel.rs`); `tx_gas_of_receipt`, `cumulative_gas_json` and `log_index` (`crates/xone-rpc/src/json.rs`). Tests: `the_eip8116_row_is_an_ethereum_devnet_row_only`, `eip8116_follows_its_devnet_row`, `eip8116_sums_per_tx_gas_and_counts_logs_in_the_receipt`. The `hegota-devnet-0` notes do not list it in scope. | Consensus-rules maintainer |
| 8131 Unified transaction content floor | Draft (text `86aa2c4f`) | devnet row `eip8131Time` (Considered for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **tracked, devnet row only.** Code: the genesis row `eip8131Time` (`crates/xone-chainspec/src/ethereum.rs`, `eip8131_time`; refused on chain ids 1, 11155111, 17000, 560048, 50 and 51, without `amsterdamTime`, or before it) sets `XdcRules::eip8131` (`crates/xone-evm/src/spec.rs`). The floor adds 64 gas per byte of each EIP-7702 authorization (133 bytes) and each blob versioned hash (32 bytes) through `gas::eip8131_floor_extra`: revm in `validate_initial_tx_gas` (`handler.rs`), evm2 in the `adjust_intrinsic_gas` hook (`evm2_xdc_tx.rs`), and the pool, FOCIL and t9n through `IntrinsicTables::of_auth`. The calldata and access-list terms are already the Amsterdam floor (EIP-7976 and EIP-7981 at 64 gas a byte on the EIP-2780 base), so intrinsic gas does not change. Frame transactions keep their own floor. Tests: `the_eip8131_row_adds_authorizations_and_blob_hashes_to_the_floor`, `eip8131_counts_authorizations_and_blob_hashes_in_the_floor_on_both_engines` (`crates/xone-evm/tests/evm2_xdc.rs`), `the_eip8131_row_is_an_ethereum_devnet_row_only`. No built-in network or shipped genesis sets the row. Open: EEST fixtures for it do not exist yet; `hegota-devnet-0` lists it out of scope. | EVM maintainer |
| 8163 Reserve `EXTENSION (0xae)` | Review (text `6c7f0f20`) | none (Considered for Inclusion in EIP-8081; not in the hegota-devnet-0 scope) | **tracked: no client change needed.** The EIP requires `0xae` to behave exactly like `INVALID` and says it needs no execution-client change. `0xae` is unassigned in revm and evm2. Test: `crates/xone-evm/tests/eip8163_extension_reserved.rs` (halts like `INVALID`, also as the last byte; leaves JUMPDEST analysis alone; mainnet, Hoodi after Amsterdam and `bogotaTime`; revm and evm2). Re-check if a future opcode EIP claims `0xae`. | EVM maintainer |
| 8173 Foundations of EVM control flow | Review (text `8ab0ddfa`), Informational | none (Proposed for Inclusion in EIP-8081) | **not for the execution client.** Informational: it sets no opcode, gas, validation or format rule. Its executable part is EIP-7979 (row above). Scoping note: `docs/decisions/hegota-opcode-eips.md`. | EVM maintainer |
| 8256 Blob streaming | Draft | none | **not now.** Unlisted in the Glamsterdam and Hegota lists. Trigger: a fork schedules it. Decision record: `docs/decisions/eip-8256-not-now.md`. | Consensus-rules maintainer |
| 8279 Block access list byte floor | Draft (text `b4b2ac74`) | none (Considered for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **not now.** No code. The EIP meters EIP-7928 block access list bytes at runtime and folds them into the EIP-8131 transaction floor, to cap worst-case block size. It requires 2780, 7623, 7702, 7825, 7928, 7976, 7981, 8037, 8038 and 8131, so it follows the 8131 row. The `conformance/hegota-devnet-0/notes/hegota-devnet-0-2026-12-11-1413IST.md` does not list it as in scope for `hegota-devnet-0`. Trigger: EIP-8131 is scoped. | Consensus-rules maintainer |
| 8360 `TCREATE` opcode | Draft (text `b10b1fb7`) | none (Considered for Inclusion in EIP-8081; not in the hegota-devnet-0 scope) | **not now.** No code. The opcode number is still TBD in the EIP text. `CREATE2` with a `0xfe` address prefix, no deployer nonce bump, code and nonce dropped at the end of the transaction, `SLOAD`/`SSTORE` halt in its context, its own EIP-8037 state-gas table and EIP-7928 rules. Design note: `docs/decisions/hegota-opcode-eips.md`. Trigger: an opcode number and a devnet or fork that scopes it. | EVM maintainer |
| 8368 CPSB recalibration for new gas limit | Draft (text `582684e2`) | none (Proposed for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **not now.** No code. The EIP re-derives the cost per state byte (CPSB) of EIP-8037 for a new reference block gas limit; it requires 8037. `docs/decisions/hegota-opcode-eips.md` already notes that a `TCREATE` quote of CPSB would inherit any change to it. The `conformance/hegota-devnet-0/notes/hegota-devnet-0-2026-12-11-1413IST.md` does not list it as in scope for `hegota-devnet-0`. Trigger: a devnet scopes it or a fork schedules it. | Consensus-rules maintainer |
| 8369 VOPS Profiles for FOCIL eligibility | Draft (Informational) | none (Proposed for Inclusion in EIP-8081) | **not now** for enforcement; a classifier ships behind the devnet-only `engine.vops-profiles` key. Blocked: Profile 2 and omission replay, payload rejection, the ePBS interplay, and EIP-8250 and EIP-8272. Decision record: `docs/decisions/vops-profiles-focil-eligibility.md`. | Engine API maintainer |
| 8372 Normalized state gas limit | Draft (text `47427863`) | none (Proposed for Inclusion in EIP-8081 (read at `ethereum/EIPs` `c4f09a4f`, 15 Dec 2026)) | **not now.** No code. The EIP scales and normalizes the state-gas limit to better balance state-gas and execution-gas utilization; it requires 8037. The `conformance/hegota-devnet-0/notes/hegota-devnet-0-2026-12-11-1413IST.md` does not list it as in scope for `hegota-devnet-0`. Trigger: a devnet scopes it or a fork schedules it. | Consensus-rules maintainer |

The rows for 5920, 7979, 8163, 8173 and 8360 were read on 13 Dec 2026 at the EIP text commits they name.

Note on 7939 status: the audit list said "Osaka"; the file now says Final.

## Hegota devnet-0 (Bogota) EIPs

These four EIPs are scheduled by the `bogota` fork of the Hegota devnet-0 shape. Their official
fixtures are `tests-hegota-devnet@v0.1.0` (`conformance/eest/PIN-hegota`). The gate is
`conformance/eest/baseline-hegota.json`, run by the nightly `eest-hegota` job
(`.github/workflows/ci.yml`): pass counts per fork directory, an empty allowlist and `allow_max` 0.
Every case of the gated directories passed when the baseline was recorded (14 Dec 2026): state_tests
for_bogota 28,498, blockchain_tests for_bogota 38,172, the five BPO and transition directories
512, transaction_tests for_bogota 173. The case counts below are the fixture cases under
`bogota/eip<n>_*` of the release; the gate counts them inside the for_bogota rows.

| EIP | Fixture directory | state_tests cases | blockchain_tests cases |
|---|---|---:|---:|
| 8141 Frame transactions | `eip8141_frame_transactions` | 1,794 | 1,847 |
| 7851 Code-controlled delegation | `eip7851_code_controlled_delegation` | 871 | 1,061 |
| 8151 Account code restricted ecRecover | `eip8151_account_code_restricted_ecrecover` | 845 | 847 |
| 8483 PQ material registration | `eip8483_pq_material_registration` | none | 125 |

Status here means the official devnet fixtures pass under `--state.eth`. It is not a claim about
the EIPs' final text, which are Drafts, and it is not a post-quantum security claim.

**8151 base gas.** The EIP text lowered the ECRECOVER base from 3,000 to 2,800 after these fixtures
were cut (ethereum/EIPs#12854, merged at `aa898f9d`): 5,900 with a cold recovered account, 3,000
with a warm one. Bogota keeps 3,000, the price `hegota-devnet-0` and its fixtures run, so a node on
that devnet does not split. The 2,800 base is the devnet row `eip8151Base2800Time`
(`crates/xone-chainspec/src/ethereum.rs`, `eip8151_base_2800_time`; needs `bogotaTime` and not
before it; refused on chain ids 1, 11155111, 17000, 560048, 50 and 51 and on every XDC genesis).
It sets `XdcRules::eip8151_base_2800` and `PrecompileRow::eip8151_base_2800`; both engines run the
stock 3,000 precompile on 200 more gas and charge 200 less (`precompiles.rs`,
`evm2_precompiles.rs`). XDC's `restrictedEcrecoverBlock` price is unchanged. Tests:
`eip8151_base_2800_prices_ecrecover_at_5900_cold_and_3000_warm` and
`eip8151_base_2800_runs_the_same_on_both_engines` (`crates/xone-evm/tests/evm2_bogota.rs`),
`the_eip8151_base_2800_row_is_an_ethereum_devnet_row_only`. Pending: official fixtures at 2,800
wait for ethereum/execution-specs#4154 (open).

## Notes for the EIPs not shipped

**7745.** It replaces the header's `logs_bloom` field with `log_index_root`, the root of an SSZ log
index (it requires EIP-7916 for `ProgressiveList`). In xOneRS that would change the header encoding
and hash, the places that read or write `logs_bloom` (consensus body checks, EVM special handling,
RPC JSON and subscriptions, sync codecs), and log filtering. It also needs a new index structure
maintained per block. Ethereum rules only: it would not apply under XDC rules. Trigger to start: a
fork schedules it (it names a `FORK_TIMESTAMP`), or a devnet asks for it. Until then nothing changes.

**8077.** It adds a source address and a nonce to each entry of the `NewPooledTransactionHashes`
message (0x08) in a new `eth` version. The EIP assigns no version number yet ("eth/XX"), and eth/73
is EIP-8408 here, so xOneRS offers it as local devnet version 90
(`crates/xone-net/src/eth/sender_announce.rs`) only with `--net.eth-tx-sender-announce`, default
off. That version is eth/72 with `[types, sizes, hashes, sources, nonces, mask]` in 0x08: the two
EIP lists follow the hashes as in the EIP text and the eth/72 custody mask stays last, where eth/72
appends it. The 0x08 bytes of eth/66 to 73 do not change (`crates/xone-net/tests/eth_sender_announce.rs`).
Announcements to a peer on that version carry each sender and nonce
(`crates/xone-builder/src/txpool/propagate.rs`). Fetch scheduling
(`crates/xone-builder/src/txpool/announce.rs`) skips a hash of type 0x00 to 0x04 whose nonce is below
the account nonce of its source or more than 64 above its pending nonce; per the EIP, the nonce of a
frame transaction (type 6) is never compared with the account nonce and `<source, nonce>` is never
its identity. A delivered sender or nonce unlike the announced one drops the peer, like a wrong type
or size. Trigger to move it to `PUBLIC_VERSIONS`: the version number is assigned and another client
announces it on a public network.

**7904.** The EIP is Informational. Its Specification says it makes no change to the gas schedule and
its analysis concludes that no compute gas cost needs repricing at its 100 Mgas/s target. No fork has
adopted any repricing from it, so no xOneRS gas table changes. The throughput gate in
`ci/bench-replay.sh` compares Mgas/s of two binaries and takes no gas costs from the EIP. No change
until a fork adopts a repricing.
