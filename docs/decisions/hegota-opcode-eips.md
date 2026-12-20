# Decision record: the Hegota opcode EIPs 5920, 7979, 8163, 8360 and 8173

Date: 13 Dec 2026

## Decision

None of the five opcode EIPs on the Hegota list (EIP-8081) is built now. Each has a row in
`docs/spec/eip-status.md`. EIP-8163 needs no client change, and a test holds that `0xae` stays
unassigned. EIP-8173 is Informational and has nothing to build. EIP-5920 and EIP-8360 have the
design notes below, and EIP-7979 and EIP-8173 have the scoping notes below, so the work can start on
the day a devnet or fork scopes one of them.

No rule changes on mainnet, Sepolia, Hoodi or a `bogotaTime` chain.

## Pinned texts

All from `ethereum/EIPs` `master`, read 13 Dec 2026 (the last commit that touched each file):

| EIP | Commit | Status | EIP-8081 list |
| --- | --- | --- | --- |
| 5920 `PAY` | `5bd4adfc5fd13867ba1b46b0f7b65c8c5b4fa199` | Draft | Considered |
| 7979 Call and return opcodes | `3af21509df4a2fa9f3fda3fcdd7950192d412535` | Review | Considered |
| 8163 Reserve `EXTENSION (0xae)` | `6c7f0f20f597f560a3440a981efe8a4f50729752` | Review | Considered |
| 8360 `TCREATE` | `b10b1fb797ca0432cd9892cb9b2f0ede8301bec0` | Draft | Considered |
| 8173 Foundations of EVM control flow | `8ab0ddfa04532a433875bbd9b9a22d1165fa0b7a` | Review (Informational) | Proposed |

The hegota-devnet-0 notes (`conformance/hegota-devnet-0/notes/`) list EIP-8163 ("directed to
ACDE") and EIP-8360 as out of scope for that devnet. No execution-spec fixtures exist for any of the
five (the execution-specs `tests/bogota` tree holds only the EIP-8141 tests). Reference branches
exist in `ethereum/execution-specs`: `eips/bogota/eip-5920`, `eips/bogota/eip-7979`,
`eips/bogota/eip-8163` and `eips/bogota/eip-8360`; there is none for EIP-8173.

## Rules for the day one of them is scoped

- Ethereum rules only. None of these applies under XDC rules.
- Do not put them under `bogotaTime`. That key is the hegota-devnet-0 profile (EIP-8141, 7851, 8151,
  8483, 8253), and turning on more opcodes under it would change that profile. Each EIP gets its own
  devnet-only custom genesis key, read in `rules_at` (`crates/xone-evm/src/spec.rs`) into a new
  `XdcRules` flag that no built-in network sets, in the style of `proofFramesTime`. Check that the
  new key does not enter the fork ID (`crates/xone-chainspec/src/forkid.rs`) unless a fork schedules it.
- Both engines. revm runs frames, system calls, traces and `eth_simulateV1`; evm2 runs plain block
  transactions. A new opcode goes into both, following the EIP-7851 pattern (`self_delegate.rs`,
  `evm2_self_delegate.rs`, `evm2_bogota.rs`), and is checked with a both-engines sweep like
  `crates/xone-evm/tests/evm2_bogota.rs`.
- Flag off must be identical: the Amsterdam fixtures of the pinned EEST release, the rule-flag,
  precompile-set and intrinsic-gas vector tests (`crates/xone-evm/tests/vectors.rs`) and the
  hegota-devnet-0 parity runs stay as they are.

## EIP-8163 `EXTENSION (0xae)`

The EIP reserves `0xae` so that it never becomes an Ethereum L1 opcode. On L1 it MUST behave exactly
like `INVALID (0xfe)`: an exceptional halt that consumes all gas (rule 1); no effect on JUMPDEST
analysis (rule 2); no effect on any later validation other than what `INVALID` has (rule 3). Its own
text says it needs no execution-client change.

In xOneRS `0xae` is unassigned in revm and evm2, and no xOneRS opcode (the EIP-8141 frame opcodes
`0xaa` and `0xb0` to `0xb7`, EIP-7851 `0xa7`) uses it. `crates/xone-evm/tests/eip8163_extension_reserved.rs`
holds rules 1 and 2 on both engines under mainnet (Osaka), Hoodi after Amsterdam and `bogotaTime`.
Rule 3 has nothing to check until code validation exists (see EIP-7979 below). Tracers may name the
opcode `EXTENSION`; that is cosmetic and left out.

## EIP-5920 `PAY` (design note)

Semantics at the pin: `PAY` (`0xfc`) halts in a static frame (EIP-214); pops `addr` then `val`;
halts if the high 12 bytes of `addr` are not zero; charges gas; marks `addr` warm; moves `val` from
the running account to `addr` only if the balance covers it; pushes 1 on success and 0 when the
balance is short. It does not call `addr`, so no code runs there.

Gas at the pin: cold or warm account access (EIP-2929), plus `GAS_NEW_ACCOUNT` when `addr` does not
exist and `val` is not zero, plus `GAS_CALL_VALUE` when `val` is not zero. It requires EIP-7523 (no
empty accounts).

Open points against the rules xOneRS already runs (Amsterdam), to settle from the EELS
`eips/bogota/eip-5920` branch before code:

- EIP-8038 reprices account access. Whether `PAY` takes the EIP-8038 cold and warm prices.
- EIP-8037 prices a new account in state gas. Whether the `GAS_NEW_ACCOUNT` term becomes the EIP-8037
  state-gas charge, as it does for `CALL` with value.
- EIP-7708 logs ETH transfers. The pinned text does not say whether `PAY` emits the EIP-7708 transfer
  log; a `CALL` with value does.
- EIP-7928: `addr` and the running account enter the block access list with their balance changes.

Code areas: the instruction on both engines; the access-list builder (`crates/xone-executor/src/bal.rs`)
sees an ordinary balance change. About 400 lines with tests, once the open points are fixed.

## EIP-8360 `TCREATE` (design note)

Semantics at the pin: as `CREATE2`, except that the address is
`keccak256(0xfe || deployer || salt || keccak256(init_code))[12:]`; the deployer's nonce is not
increased in any outcome; at the end of the transaction the account's code and nonce are dropped and
only its balance stays (an empty account is removed under EIP-161); `SLOAD` and `SSTORE` halt in the
context of a `TCREATE` account (`TLOAD`/`TSTORE` work); `CREATE`, `CREATE2` and a nested `TCREATE`
are allowed; `SELFDESTRUCT` in its context acts as for an account not created in the transaction.

Gas at the pin: `BASE_OPCODE_COST` (100) plus the execution-gas costs of `CREATE2`, without the
new-account charge and without the EIP-8037 code-deposit state gas; the EIP-8037 code-deposit hash
cost is kept. Balance changes of a `TCREATE` account follow the EIP's own state-gas table (charge on
the first balance written to an account that started at zero, refill when it returns to zero).
Account access follows EIP-8038. The EIP quotes `CPSB` from EIP-8037, so it inherits any change to
that value (EIP-8368 is a placeholder for one).

EIP-7928: a `TCREATE` account has no storage entries and no `nonce_changes` or `code_changes`; the
end-of-transaction finalization runs before the transaction's post values are taken for the list.
EIP-7708: transfer logs are unchanged.

Blocking point: the opcode number is "TBD" in the EIP text, so not even the instruction slot can be
reserved. Code areas when it is fixed: `CREATE2` on both engines, the per-transaction set of
`TCREATE` accounts in the journal, the end-of-transaction state diff (`crates/xone-evm/src/api.rs`
`StateDiff`), the state-gas accounting of the handler, and the access-list builder. About 800 lines
with tests; the widest of the five.

## EIP-7979 call and return opcodes (scoping note)

Three instructions and a per-frame return stack: `CALLSUB` (`0xbc`, 8 gas) pops a destination that
must be a `CALLDEST` and pushes PC + 1 on the return stack (at most 1024 entries); `CALLDEST`
(`0xbb`, 1 gas) marks an entry and is otherwise a no-op, and is also a valid `JUMP`/`JUMPI`
destination; `RETURNSUB` (`0xbf`, 5 gas) pops the return address and halts on an empty return stack.
`0xbd` and `0xbe` stay unassigned. None of these collides with an opcode xOneRS uses today.

What changes: JUMPDEST analysis must also record `CALLDEST` positions, and where EIP-8024 is active
(Amsterdam) it must skip a valid `DUPN`/`SWAPN`/`EXCHANGE` immediate as it skips `PUSH` data. In
revm that analysis lives in the pinned `revm-bytecode` crate, so it is a change to an external crate
(a patch or a wrapper), not to xOneRS code alone; evm2 has its own analysis and instruction table. The
code cache (`crates/xone-evm/src/evm2_code.rs`) must key the analysed form by rule set, because the
same code analyses differently with and without the EIP. Test vectors: the EIP's own test cases
(simple routine 17 gas, two levels 34 gas, invalid destination, empty return stack, subroutine at
end of code 29 gas) and the EELS `eips/bogota/eip-7979` branch. About 800 lines across both engines.

## EIP-8173 foundations of EVM control flow (scoping note)

Informational. It explains static and dynamic control flow, calls and returns, balanced control flow
and symbolic execution, and argues for validated code. It defines no opcode, gas, validation or
encoding rule, so there is nothing for the execution client to build. Its executable companion is
EIP-7979. A later EIP that adds deploy-time code validation would be a new row and must respect EIP-8163
rule 3 (`0xae` validates as `INVALID` does).

## What would reopen it

A devnet or a fork that scopes one of these EIPs, or a new text commit that changes a rule above. Then
the EVM maintainer opens an issue for that EIP, pins its text and the EELS branch, and builds it under
its own devnet key.

## Links

- Status table: `docs/spec/eip-status.md`
- Test: `crates/xone-evm/tests/eip8163_extension_reserved.rs`
- Hegota list: https://eips.ethereum.org/EIPS/eip-8081
