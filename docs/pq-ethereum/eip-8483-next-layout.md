# EIP-8483 next layout (b65a0196) in xOneRS

Status: lab tool only, behind `Layout::Next` in `labs/pq/eip8483-reg`. hegota-devnet-0 parity is unchanged:
the default layout stays `Layout::Devnet0`, and `conformance/hegota-devnet-0/manifest.toml`
`eip8483_commit` stays `c589aaac`. Not a compliance claim.

The contract sizes in this note (2,064-byte calldata, 190-byte record, six slots, 36-byte key,
1,894-byte proof) follow EIP-8483 `b65a0196`. They are superseded for the devnet-1 contracts by
sys-asm#62 `bc5fa024` and EIPs#12927 `93d91e25` (`Layout::Devnet1`: 2,394 / 128 / 2,352-byte
calldata, 150-byte and 108-byte records, five and four slots, 40-byte key, 2,264-byte signature).
`Layout::Next` remains available. It is not the devnet-1 profile.

## Re-read (SOURCE-READ, 15 Dec 2026)

`EIPS/eip-8483.md` at ethereum/EIPs `b65a0196` (head of the file on master), file sha256
`eeccc87d866d9518cc941ebe8ee435833a99df3d408454e9495af0b7c960e71e`. Commits since the devnet-0 pin `c589aaac`:

| commit | date (UTC) | change | in this PR |
|---|---|---|---|
| `69009217` | 13 Dec | constant registration fee (0.0005 ETH, provisional) | no code: the fee is the contract's |
| `c0a4ab4c` | 13 Dec | proof of possession at any leaf (text) | `verify_pop_with(Layout::Next, ..)` |
| `318e714a` | 14 Dec | drop the leaf-0 check from the bytecode | as above |
| `43e55e93` | 14 Dec | `0x01` validators may register (text; the contract cannot read credentials) | no code |
| `b65a0196` | 14 Dec | `target_pubkey` and `sweep_threshold`; 190-byte record; 2,064-byte calldata; six slots | `validator_calldata_next`, `check_and_dequeue_with`, `next_validator_queue_slots` |

ethereum/EIPs#12927 at `93d91e25` (16 Dec 2026) is the devnet-1 text, implemented as
`Layout::Devnet1`, not as a change to this layout. [the draft leaf interchange format](https://github.com/ethereum/EIPs/pull/12926) still bears on the
ledger. The 160-bit proof is the devnet-1 signer, not this layout's 1,894-byte proof. The lab tool
signs it with the fork pin `0f4c99b4`. `leanvm-crosscheck` checks those bytes with leanVM
`bindings-v0.24.0` (rev `8b49ee6b`). The executor runs the same validator fixture through the
pinned verifier runtime.

## Layouts

| | devnet-0 (`c589aaac`, default) | next (`b65a0196`) |
|---|---|---|
| validator calldata | 2,014 = bls 48 + pq_data 72 + proof 1,894 | 2,064 = bls 48 + pq_data 72 + target 48 + threshold 2 + proof 1,894 |
| validator record | 140 = source 20 + bls + pq_data | 190 = source 20 + bls + pq_data + target + threshold |
| validator queue slots | 5 | 6 |
| builder | 1,978 / 104 / 4 slots | unchanged |
| proof leaf | 0 only (R8483-05) | any leaf |

## Ledger rules under the next layout

- R8483-03 and R8483-04 still refuse a second (BLS key, chain id) or the other role for one key: the EIP
  says operators MUST use separate leanXMSS keys per network and per validator or builder.
- R8483-05 (leaf not 0) applies to the devnet-0 layout only.
- R8483-07: devnet-0, the key has no leaf 0; next, the key cannot sign at the leaf the ledger recorded.
- The ledger signs at the first leaf of the key's range and writes that leaf in the intent line
  (`I <pk> <bls> <chain_id> <role> <leaf>`). A rebuild returns the stored bytes, or signs again at the same
  leaf after a crash (deterministic), as the EIP requires. A leaf-0 proof made under the devnet-0 layout is
  returned as is under the next layout.
- Not done (OPEN): exporting used leaves for consensus signing after the migration fork, as described in the draft leaf interchange format above.

## Executor

The executor runs the contract code of the genesis and counts the storage keys it reads. The block-list
pin for a full drain is the devnet-1 bytecode (five and four slots, three fixed keys: 9,224 items,
gas limit 18,448,000), read from the runtime in `crates/xone-executor/src/bal.rs`. The six-slot
arithmetic for this layout is no longer that pin. `xone_requests_total` reads the record width from
the registration runtime. The devnet-0 runtimes name 140 and 104. The devnet-1 runtimes name 150
and 108. A runtime that names no width is counted at 140 and 104.

## Also fixed

`labs/pq/eip8483-reg/Cargo.toml` had `rust-version = "0.2.21"` (a version stamp in the wrong field), so the
crate did not load (`cargo` refuses it with edition 2021). It is now `1.100`, the workspace value.
