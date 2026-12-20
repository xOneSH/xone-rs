# Research: an XDC stateless guest for zkVMs (deferred)

Status: deferred. No code. This note records what blocks a zkVM build today and the smallest
path to one, so the work can start from here.

## What blocks it

`xone_executor::stateless` uses `xone_consensus::{chain, verify, v2::epoch_switch}`. The
`xone-consensus` crate depends on `xone-db` (libmdbx, C code) and `xone-signer`. A zkVM guest
(RISC-V, `no_std` or `alloc` only, no C and no OS) cannot link either.

The uses are in three modules only:

| module | what it takes |
|---|---|
| `unit.rs` | `xone_db` types and the store of the consensus unit, `xone_signer` for the local or remote signer |
| `v2/safety.rs` | `xone_db::{Address, Cause, Durability, B256}` for the persisted BFT safety state |
| `v2/bft/mod.rs` | `xone_db::Durability` |

The verification side (`chain`, `verify`, `v2::epoch_switch`, the V1 and V2 header and QC
checks) does not need a store or a signer.

## Smallest path

1. Take `Address` and `B256` from alloy directly, and move `Cause` and `Durability` (two
   small enums in `xone-db/src/lib.rs`) to a crate without C dependencies.
2. Put `unit`, `v2::safety` and the BFT driver behind a default feature (`node`) of
   `xone-consensus`, so `default-features = false` gives verification only.
3. Give `xone-executor` the same split: `stateless` with `alloc` crypto providers (secp256k1
   recovery, keccak, the precompiles revm runs) selected per target.
4. A guest crate outside the main workspace (as ethrex's `crates/guest-program`): read the
   witness and the block, run `stateless`, commit the header hash and the state root. One
   binary per zkVM (SP1, ZisK, OpenVM), each with its own crypto provider.
5. A host command that runs the guest in the zkVM's executor on stored blocks and prints the
   cycle count per block, per precompile and per opcode, and a CI job that diffs the counts.

## Why deferred

- There is no prover consumer of XDC block proofs yet: no light client, bridge or rollup asks
  for one, so the cycle report would have no user.
- Steps 1–3 touch the consensus crate's public surface. They are worth doing when a consumer
  needs them, with that consumer's zkVM chosen, since each zkVM has its own crypto precompiles.
- The witness the guest would read already exists: `debug_executionWitness` serves it from
  memory and disk state, and `xone verify stateless` runs `stateless` on it natively.

A RISC-V precompile backend is deferred for the same reason. No EIP schedules it
(`EIPS/eip-7773.md` and `EIPS/eip-8081.md` on `ethereum/EIPs` `master`, commit `c589aaac4f1e`), and Ethereum
mode follows only what Ethereum schedules. Record: `docs/decisions/riscv-precompile-backend-not-now.md`.

Reopen the zkVM stateless guest issue when a consumer of XDC block proofs is named; start at step 1.

## References

- ethrex `crates/guest-program/stateless-validator` (commit `fc7d6925`): its own workspace,
  `alloc` crypto per zkVM, bins for SP1, ZisK and OpenVM, a crypto parity test.
- rsp `bin/client` and `bin/host` (commit `5afe72eb`): the guest reads input, executes and
  commits the header; the host reports cycle counts per precompile and opcode, and CI diffs them.
