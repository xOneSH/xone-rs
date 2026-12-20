# Proposal: restrict `ecrecover` for registered accounts

**This is research. It changes no code, no consensus rule and no wire byte, and it activates nothing.** No fork row is added. Where this page names a fork it uses the symbols `P` and `S` only. Nothing here claims that an account is safe or quantum resistant.

## 1. Problem

After an account is registered as `hybrid` or `pq-only`, its old secp256k1 key still produces valid `ecrecover` results. Two existing pages say so:

- [pq-tx-type.md](../pq-tx-type.md) lines 99 to 101: `0x01` (`ecrecover`) and in-contract `ecrecover` "stay as they are, for history and for `classical` accounts". A contract that authorises by `ecrecover` alone keeps a classical path for a `hybrid` account, and wallets and dapps "must check the registry mode".
- [builders.md](../builders.md) line 16: after an account is `pq-only`, a contract that trusts `ecrecover` for that account's authority "would be trusting a key the account no longer uses".

Examples of such contracts are token permits, EIP-712 orders, multisig approvals and oracle reports. A holder of the old key can still sign them. Immutable contracts cannot be changed to read the registry. This page compares three ways to deal with that.

## 2. Options

| Option | What it does | Needs a fork | Changes what existing contracts see |
| --- | --- | --- | --- |
| A | `ecrecover` (precompile `0x01`) returns the zero address when the recovered address is a registered `pq-only` account at fork `P`, or a registered `hybrid` account at fork `S`. | yes, one row for `P` and one for `S` (owner decision; no row added) | yes, for registered accounts only |
| B | No protocol change. Run the census (section 5) and contact the owners of the contracts it finds. | no | no |
| C | A and B together: outreach first, then the protocol rule. | yes, as A | yes, as A |

What each option leaves open:

- A: a contract that does not call `ecrecover` is not covered. A contract that treats the zero address as a valid signer would accept the new result (section 4).
- B: a contract that nobody can reach, or that is immutable, stays exposed. The census finds contracts by bytecode pattern only, so it has blind spots ([builders.md](../builders.md) section 3).
- C: carries both the cost of A and the effort of B.

Contract wallets (account abstraction) are an affected class under every option. A smart account that validates an ECDSA signature in contract code (an ERC-4337 `validateUserOp`, an ERC-1271 `isValidSignature`, or a multisig) calls `ecrecover` and trusts the recovered address, so it keeps a classical authority exactly like a direct `ecrecover` user. Whether XDC has such deployments is **unknown**: no census has been run, and no count or balance is claimed here. How each option treats the class:

| Option | Contract wallets whose signer is a registered account | Contract wallets whose signer is not registered |
| --- | --- | --- |
| A | The wallet's `ecrecover` returns the zero address for a registered signer at `S` or `P`. A wallet that rejects the zero address stops accepting that signer, which is the intended effect; a wallet that treats the zero address as a valid signer would accept it (section 4). The wallet's own funds are not moved to a PQ rule, only its classical signer is refused. If that signer is the wallet's only one (`hybrid` account at `S`, `pq-only` account at `P`) and both spending and signer rotation need its ECDSA approval, the funds become unreachable. Such a wallet must rotate its signer or set up a recovery path before the fork that applies to its signer's mode. | Unchanged. |
| B | The census (section 5) lists candidate wallet addresses only; it does not resolve a wallet's signers or read their registry modes. Outreach must ask each owner for the signers and check them against the registry; nothing changes on chain. An immutable wallet stays exposed. | May be listed if it calls `0x01`; the signer check above separates the two columns. No action needed from the protocol. |
| C | Outreach to the listed wallets first, then the rule of A. | As B. |

A wallet whose signer is a contract (another wallet), or one that verifies a signature by an on-chain library or a proxy, may not be found by the bytecode pattern (section 5).

Which option, and whether `P`, `S` or both: **owner decision; not chosen.** The plan row is D-12 in [pq-xdc-mainnet-migration.md](../../plans/pq-xdc-mainnet-migration.md).

## 3. Compatibility with EIP-8151

EIP-8151, "Account Code Restricted ecRecover", is a Draft. We read it at ethereum/EIPs commit `bb878a2919f8d4777647f57e0dc21a5f55a6d587` on 2026-12-07 (https://github.com/ethereum/EIPs/blob/bb878a2919f8d4777647f57e0dc21a5f55a6d587/EIPS/eip-8151.md). Everything in this section about the EIP is the EIP's own statement. **Not verified by us.**

The EIP applies the EIP-3607 code rule to `ecRecover`: after a successful recovery, the precompile returns the address only if the raw code of that address is empty or is exactly an EIP-7702 delegation indicator. Option A has the same aim but differs in three ways.

| Difference | EIP-8151 (as stated by the EIP) | Option A | What it means for callers |
| --- | --- | --- | --- |
| What is checked | The raw account code of the recovered address. | The registry entry of the recovered address (mode `hybrid` at `S`, `pq-only` at `P`). | A migrated account that has code (for example a delegated account that later holds other code) is rejected by the EIP and not by A unless it is in the registry. A registered account with a delegation indicator is rejected by A and permitted by the EIP. A caller cannot assume the two rules agree on which accounts are refused. |
| Output when refused | Empty output, with `success = 1`; the same as a failed recovery. | The 32-byte zero address, with `success = 1`. | A caller that tests `RETURNDATASIZE == 0` as "invalid signature" sees a refusal as invalid under the EIP, and as a valid signer `0x00..00` under A. A caller that compares the returned word with an expected signer is only fooled if that signer is the zero address. The EIP's rationale argues for empty output for this reason. A is a different outcome from the existing invalid-signature output, and the first A decision must weigh that. |
| Gas | A state-read charge on every successful recovery: 3100 gas cold or 200 gas warm on top of the base 3000 (EIP's own figures), and a block access list record. | Registry read. Whether it is charged, and how much, is not set here. | A caller that forwards a fixed 3000 gas to `ecrecover`: under the EIP it runs out of gas whenever recovery succeeds (the EIP says so). Under A the answer depends on the gas rule chosen for the registry read; if A adds no charge, such a caller is unchanged. A caller that reads return data must handle the zero address under A and empty output under the EIP. |

The empty-output form is a design point for the owner: A can be written to return empty output instead of the zero address, which removes the second difference. That is a variant of A and is not chosen here.

## 4. Vectors

Each row is a spec vector to be turned into a test when the owner picks an option. "Same" means the same return data, the same gas and the same call behaviour as `ecrecover` has today. Under option A the restriction starts only at the fork row for `S` (hybrid) or `P` (pq-only). The columns are keyed by which forks are active, so the order of `P` and `S` is not assumed; the migration plan sets that order.

| # | Case | Neither active | Only `S` active | Only `P` active | Both active | Check |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Valid signature, recovered address is a `classical` account (mode 0 in the registry) | recovered address | same | same | same | Return data, gas and call behaviour are the same as today. |
| 2 | Valid signature, recovered address is not in the registry | recovered address | same | same | same | Same as row 1. |
| 3 | Valid signature, recovered address is a `hybrid` account | recovered address | zero address | recovered address | zero address | Refused only where `S` is active. |
| 4 | Valid signature, recovered address is a `pq-only` account | recovered address | recovered address | zero address | zero address | Refused only where `P` is active. |
| 5 | Invalid signature (malformed `v`, `r` or `s` out of range, or failed recovery) | empty output | same | same | same | The existing invalid-signature output stays empty output. It is not the zero address. |

Rows 1, 2 and 5 are a requirement on option A: they keep today's return data, gas and call behaviour (a caller that forwards a fixed 3000 gas still works). If the owner picks a gas rule for the registry read that changes the gas of rows 1 and 2, that rule is outside option A as written here, and these rows must be split into a result check and a gas check. The gas rule is not chosen (section 6).

The zero address of rows 3 and 4 and the empty output of row 5 are two different outcomes: 32 bytes against `RETURNDATASIZE == 0`. A test must assert both. If the owner sets `S` and `P` to the same fork, rows 3 and 4 merge.

The fork symbols: `S` is the fork row where `hybrid` accounts are refused, `P` is the one where `pq-only` accounts are refused. **Owner decision; no row added.**

## 5. Census method

The census asks which contracts on the chain call `ecrecover`, and how much native balance they hold. It uses the existing read-only script [`labs/pq/ecrecover_census.py`](../../../labs/pq/ecrecover_census.py) and the contract-wallet hint of this section is part of it.

1. The owner names a datadir (a snapshot). Nothing here names one.
2. On that datadir: `xone db dump --datadir <dir> --nostorage --out state.jsonl` (code included). Stop the node first for a large state ([xone db dump](../../cli/commands/xone-db-dump.md)).
3. `python3 labs/pq/ecrecover_census.py state.jsonl --out report.json` reads one file and has no network access.
4. Read from `report.json`: contracts that call precompile `0x01`, proxies, the native balance they hold, and the exposure classes (a, b, c) with their top addresses.

Contract wallets: the script also reports `aa_ecrecover_candidates`, the contracts that call `0x01` and also hold a `validateUserOp` or `isValidSignature` selector as a `PUSH4` operand, with their native balance. This is an offline bytecode hint: the selector is in the dispatcher, but the script does not show that the `ecrecover` call is inside that function. A wallet behind a proxy, one that calls a library, or one that builds the call at run time is missed, and a non-wallet that has both pieces is counted. The flag is a candidate list for outreach, not a measure of exposure. Its count on XDC is unknown: not measured.

Limits: the script finds a call by a bytecode pattern, so a call through a proxy or built dynamically can be missed. It cannot see token balances, only native balance. A class (b) account is "not observed on this chain", never "safe" ([threat-model.md](../threat-model.md) section 5).

| Quantity | Value |
| --- | --- |
| Contracts that call `0x01` on a mainnet snapshot | not measured, needs a snapshot the owner names |
| Native balance held by those contracts | not measured, needs a snapshot the owner names |
| Contract wallets (candidates) on a mainnet snapshot | not measured, needs a snapshot the owner names; whether XDC has any is unknown |
| Registered accounts affected by A | not measured; no registry is live |

No census was run on mainnet or Apothem for this page.

## 6. Open items for the owner

| Item | Status |
| --- | --- |
| D-12: option A, B or C; `P`, `S` or both | owner decision; not chosen |
| Fork rows for `S` and `P` | owner decision; no row added |
| Zero address or empty output for a refusal | owner decision; not chosen |
| Gas rule for the registry read | owner decision; not chosen |
| Which snapshot the census runs on | owner to name |
