# Native rollups: an EIP-8079 `EXECUTE` precompile (design note)

Status: research only. Nothing in the client implements EIP-8079, and this note adds no code.
The EIP is a Draft whose interface is still `TBD`, so it says how `EXECUTE` would be built here
once the text fixes it. It does not pick an address, an input layout or a gas price.

## Pinned text

`ethereum/EIPs` `EIPS/eip-8079.md` at commit `7187168b964609a36263fe65697bd48e70853484`
(21 Nov 2025, "Native rollups", Draft, Core). This is the latest commit to the file on
6 Dec 2026.

| Piece | At the pin |
|---|---|
| `EXECUTE_PRECOMPILE_ADDRESS`, `ANCHOR_ADDRESS`, `PROOF_TX_TYPE` | `TBD` (the parameter table is marked TODO) |
| Input | `chain = input[...]`, `block = input[...]`, `anchor = input[...]`, each `# TBD` |
| Output | `return Bytes(...) # TBD` |
| Logic | refuse any blob transaction; `process_unchecked_system_transaction` to `ANCHOR_ADDRESS` with `anchor`; then `state_transition(chain, block)` |
| Anchor | a `bytes32` written into a predeploy by a system transaction, as in EIP-4788 |
| Header | a new `burned_fees` 64-bit field after `withdrawals_root` |
| Gas, re-execution vs ZK proofs, proof-carrying transactions | not specified, or `TBD` |
| Test cases, reference implementation, security considerations | `TBD` |

Open questions the text leaves, all of which must be settled before code:

1. The input and output encodings, and so what "chain" means to a stateless caller: a parent
   header, a witness, or something else.
2. Gas for the inner run.
3. Whether the precompile re-executes at all or verifies a proof ("Re-execution vs ZK proofs").
4. `burned_fees` changes the header RLP and hash. On XDC that is a header format change, which
   needs a fork row before any node may produce or accept it.

## How `EXECUTE` would run here

### The inner run: the stateless executor

`crates/xone-executor/src/stateless.rs` `execute(spec, header, body, witness)` already runs a
block on a supplied witness (geth `ExecuteStateless`). It checks gas used, bloom and the
requests hash, and returns the state and receipts roots for the caller to compare. It does not
touch the node's own state. That matches what `EXECUTE` needs: the rollup's state reaches the
call only as data. The precompile would:

1. Decode the input into a header, a body, a witness and the anchor, once the EIP fixes the
   layout. Every length is checked before allocation.
2. Refuse the input if any transaction is an EIP-4844 blob transaction.
3. Run the anchor system call, then the block, both on the witness view.
4. Compare the returned roots and gas with the header, and answer in the EIP's output format.

The anchor call is new: `stateless::execute` runs the block's own pre-execution system calls,
but no rollup anchor. It would be one more unchecked system call (`system_call_unchecked`, the EIP-4788 path) before
the transactions. The
address is a parameter of the row, not a constant chosen here.

This is real re-execution of every transaction. Alt Research's eth2030
(`pkg/rollup/execute/execute.go` at `5b2bac96`) does not re-execute: it writes a sentinel account
and returns that root. It is not a reference implementation, and none of its code (LGPL-3.0) is
used.

### Where the precompile lives

Precompiles are rows of `crates/xone-evm/src/precompiles.rs` (`row()` picks the set per fork,
the same way `bogota` gates the EIP-8151 ecrecover change). revm precompiles are pure functions
of input and gas, which suits a stateless run. But `xone-evm` sits below `xone-executor`, so the
row cannot call `stateless::execute` directly. Two ways round that:

- the executor installs the `EXECUTE` function into the row set when it builds the EVM (an
  injected function, set only on a fork that enables it); or
- the stateless run moves down into a crate that `xone-evm` can depend on.

The first keeps the crate graph as it is and is the smaller change.

### Gas

The EIP prices nothing yet. Whatever it chooses, two rules are needed here:

- the inner block's gas limit is charged up front against the caller's remaining gas, so a call
  can't buy more execution than it paid for; and
- decoding the input and the witness is charged per byte before it happens.

These are bounds, not a price. The price is the EIP's to set.

### Backend

Use the backend the node already uses for the block (revm by default, or evm2 under
`xone/evm2-backend`). The inner run goes through the same `execute_unsealed` path as an import,
so it inherits whatever backend parity holds for imports. A precompile that picked its own backend would make the
outer block's result depend on build features.

### Recursion and size

- Depth 1: the inner run's precompile set has no `EXECUTE`, so a rollup block can't call it
  again.
- The input is bounded by the outer transaction's calldata. The witness also gets an explicit
  cap on nodes and bytes, checked while decoding.

### Block access lists (EIP-7928)

`crates/xone-executor/src/bal.rs` records the outer block's accesses. The inner run reads and
writes only the witness view, not the outer state, so none of its accesses belong in the outer
list. Only the call to the precompile address is recorded, under the rule that already applies
to precompile calls. This needs checking against EIP-7928 at its own pin when the work starts.

### Gating

- A research fork row only: off on mainnet, Apothem and every Ethereum network, never on by
  default.
- The `burned_fees` header field gets its own fork row. Without one the header encoding does not
  change.

## Test plan, when the text allows it

1. EELS or EEST vectors for `EXECUTE`, if they are published (none at the pin).
2. Cross-checks that need no vectors: an `EXECUTE` of a recorded block with its witness returns
   the same roots as importing that block. A changed transaction, a missing witness node or a
   blob transaction each refuses.
3. Gas bounds: a call with less gas than the inner gas limit fails before any execution.
4. Depth: `EXECUTE` inside the inner run is not a precompile.

## Until then

The EIP is tracked by the daily EIP watch. Implementation starts when the EIP fixes the input,
output and gas, or a public devnet pins it.
