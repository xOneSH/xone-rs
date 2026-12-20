# Builder guide: post-quantum dependency checks

Lab and devnet only. Nothing here activates on XDC mainnet, Apothem or Ethereum, and no date below is ours to set: the ECDSA deprecation timeline is an owner decision (see [accounts-wallets.md](proposals/accounts-wallets.md) P0-P3). This guide makes no claim of quantum resistance, speed or security. The Base and OP Stack guidance it follows is their published checklist, not verified by us (sources are in the builder guidance and census issue).

The registry modes used below (`classical`, `hybrid`, `pq-only`) are defined in [pq-tx-type.md](pq-tx-type.md). Precompile `0x01` (`ecrecover`) stays byte for byte unchanged.

## 1. Three checks for a contract or service

1. **Signature dependencies.** List every place the code verifies a signature: calls to precompile `0x01`, `ECDSA.recover` and similar library calls, EIP-712 and EIP-2612 permits, EIP-1271 wrappers, multisig and bridge verifiers. Mark each as "ECDSA only" or "scheme-agnostic". An ECDSA-only check cannot see a PQ signature.
2. **Upgradeability and admin keys.** For each contract, record whether it is upgradeable (EIP-1967 or EIP-1167 proxy, or its own upgrade function), who holds the admin or upgrade key, the signer set and the threshold. A contract nobody can upgrade needs a new deployment to change its verifier.
3. **No hard-coded scheme or size.** Do not assume a 65-byte signature, a 20-byte address derived from a secp256k1 key, or one signature per account. Take the scheme from the registry mode of the account (a view on the registry) and require `PQ_VERIFY` for registered accounts, as in pq-tx-type.md section 5. `PQ_VERIFY` takes the full public key, so read it from the registry view; an address alone is not enough. A contract that authorises by `ecrecover` alone keeps a classical path for a `hybrid` account.

## 2. XDC and Ethereum rules

- XDC chain 50 and Ethereum use the same registry modes in the lab design. Nothing is active on either; a builder cannot test a PQ path outside a devnet.
- `ecrecover` keeps working for `classical` accounts and for history. After an account is `pq-only`, a contract that trusts `ecrecover` for that account's authority would be trusting a key the account no longer uses.
- Masternode, bridge and release-signing keys are separate work items (see [bridges-release-signing.md](proposals/bridges-release-signing.md)).

## 3. Census of `ecrecover` and BN254 callers, and proxies (read-only)

`labs/pq/ecrecover_census.py` reads the JSONL of `xone db dump --datadir <dir> --nostorage` (code included, not `--nocode`; storage left out because the census never reads it) and writes one JSON report: accounts and contracts seen, contracts that call precompile `0x01`, contracts that call the BN254 precompiles `0x06`, `0x07` and `0x08`, EIP-1167 and EIP-1967 proxies, and the native balance each holds. It reads one file and has no network access. The dump runs on a datadir the owner names; a mainnet datadir needs the owner's go. The dump reads in one transaction: stop the node first for a large state ([xone db dump](../cli/commands/xone-db-dump.md)).

```
xone db dump --datadir <dir> --nostorage --out state.jsonl
python3 labs/pq/ecrecover_census.py state.jsonl --out report.json
```

How it decides:

- Code is walked opcode by opcode so push data is never read as an opcode.
- A contract is an `ecrecover` caller when a `CALL` or `STATICCALL` follows, within 10 opcodes, a push whose value is 1.
- A contract is a BN254 caller of `0x06` (ecAdd), `0x07` (ecMul) or `0x08` (ecPairing) by the same rule (`bn254_<name>_call`). A caller of `0x08` is a SNARK verifier candidate. Because 6, 7 and 8 are also common offsets and lengths, a stricter flag `bn254_<name>_direct` marks the calls where the push is within 4 opcodes of the call and only gas-building opcodes (`GAS`, `PUSH`, `DUP`, `SWAP`, `ADD`, `SUB`) lie between them. Report both and review each entry.
- An EIP-1167 proxy whose implementation address is a `0x08` caller in the same dump gets `bn254_pairing_via_1167` and is counted in `bn254.proxies_1167_of_pairing_callers`, with its balance. The implementation of an EIP-1967 proxy is in storage, so those proxies are only counted (`bn254.proxies_1967`).
- A contract is an EIP-1167 proxy when its code starts with the minimal-proxy prefix, and an EIP-1967 proxy when its code holds the implementation-slot constant.

Report: `accounts`, `contracts`, `code_missing`, `ecrecover_callers`, `proxies`, `native_balance_ecrecover_callers`, `bn254` (per precompile `0x06`, `0x07`, `0x08`: `callers`, `native_balance`, `direct_callers`, `native_balance_direct`; plus `any_caller`, `pairing_callers_holding_value`, `proxies_1167_of_pairing_callers`, `proxies_1967`), `entries` (each with `address`, `key`, `codeHash`, `balance` and the flags `ecrecover_call`, `bn254_ecadd_call`, `bn254_ecmul_call`, `bn254_pairing_call`, the three `_direct` forms, `proxy_1167`, `proxy_1967`, and `bn254_pairing_via_1167` on a proxy) and `missing_code_entries`. Exit 0: complete. Exit 1: a malformed line, named by its line number. Exit 3: the report is written but `code_missing` is above 0.

Known blind spots (the report is a list to look at, not proof):

- **Value a system contract holds for accounts.** The validator contract `0x88` has code, so its whole balance is in class `c`. If its storage is in the dump, the report adds `exposure.held_in_0x88` (voter entries per class of the voter address, owner included, candidate cap never added, difference to the balance shown). Pending refunds (`withdrawsState`) are not read: a known gap. A `--nostorage` dump has no such column; a voter whose account is not in the dump is reported as `not_in_dump`; storage keys must be all raw or all hashed. Other system contracts are not surveyed. The lab binary `census88` (`labs/pq/src/bin/census88.rs`) reads the same voter entries from a dump with the `validator_0x88` readers of `xone-state` and prints one JSON line per entry; `labs/pq/tests/census88.rs` checks that it and the script agree on a fixture. It needs raw slot keys, not slot hashes, and reads no pending refunds.

- **False positives.** Pushing 1 shortly before a call is common; some matches are not `ecrecover`. Review each entry.
- **Indirect calls.** An address built at run time, a call through a library, or a `DELEGATECALL` to a verifier is not seen.
- **Proxies.** The report does not read the implementation. A proxy's implementation has to be scanned as its own entry. Other proxy shapes are not matched.
- **Call kinds.** Only `CALL` and `STATICCALL` are counted. `CALLCODE` or `DELEGATECALL` straight to `0x01` is not.
- **No preimage.** Where the datadir has no stored address for an account (common after snap sync), the entry carries `key` (the hashed address) and `address` is null.
- **Missing code.** An account with a non-empty `codeHash` and no code in the dump (a `--nocode` dump or a missing bytecode record) is counted in `code_missing`, listed, and makes the script exit 3. It is never reported as a non-contract.
- **Code created after the scan.** The dump is a snapshot of one head block.
- **Balances** are native balances only, not tokens (`bn254.token_value` says so). The balance is what a verifier holds, not what a forged proof could release; a bridge may keep its funds in another contract.
- **BN254 results stay internal.** A report that names addresses is not committed; it stays with the owner. The advisory draft is `docs/plans/pq/bn254-builder-advisory-draft.md`, unpublished.
- The false-positive rate is not measured yet: the devnet below has one hand-made caller and no real contracts.

**Run record (shared build host, local devnet; not a chain result).** One shared pass for the census and exposure issues, 7 Dec 2026, debug build of `xone`. The datadir came from `xone network init --masternodes 1 --v2`, with a synthetic genesis alloc added: 20000 accounts with nonce 1 to 5 and balance (stand-ins for accounts that have sent transactions; no transaction was sent), 20000 with nonce 0 and balance, one empty account, a direct `ecrecover` caller, an unrelated contract, an EIP-1167 proxy and an EIP-7702 delegated account. The node only had to start to write block 0.

| Step | Wall time | Peak memory |
| --- | --- | --- |
| `xone db dump --nostorage` (40018 lines, 10.3 MB) | 0.63 s | 46 MB |
| `ecrecover_census.py` | 0.19 s | 35 MB |

Report: 40017 accounts, 9 code-holding accounts (8 contracts plus the delegated account), 0 `code_missing`, 1 `ecrecover` caller (5 native units of 1e18 in its balance), 1 EIP-1167 proxy, 0 EIP-1967. Exposure: class a 20001, class b 20005 (the 5 extra are funded genesis accounts of the template), class c 8. The seeded entries were all found. The run says nothing about speed or false positives on a real chain: a real state is orders of magnitude larger, and the dump reads in one transaction.

Next: run it on an Apothem datadir (the owner's go and a host are needed), and feed the report into the owner outreach of bridges-release-signing.md section 3.2 steps 2-3.

## 4. Bundlers and ERC-4337 accounts (devnet only)

Devnet only. This section gives inputs for a bundler or wallet author. It does not say that any bundler supports PQ accounts, and it activates nothing. The verify gas below is a devnet placeholder, not a price for any public network ([precompile-devnet.md](precompile-devnet.md)).

**Find the verify precompiles.** An account that checks a PQ signature calls a precompile from `validateUserOp`. A call to an address with no code succeeds with empty output, so a bundler must know which addresses are precompiles. A node with the `pq-devnet` feature serves `eth_getPqPrecompiles(block?)`. It returns one entry per active verify precompile: `name`, `address`, `algId`, `publicKeyBytes`, `signatureBytes`, `input` (`publicKey || signature || message`), `baseGas`, `perWordGas` and `gasIsPlaceholder`. The list comes from the same table that the executor registers on revm and on evm2. It is empty on every row without the `pq_devnet` flag (chains 50 and 51 included), and the method does not exist in a build without `pq-devnet`. `crates/xone-evm/tests/pq_verify_list.rs` and `crates/xone-rpc/tests/pq_precompiles.rs` check this.

| Precompile | Address | `algId` | Key | Signature | Base gas | Gas per message word |
| --- | --- | --- | --- | --- | --- | --- |
| ML-DSA-65 | `0x0113` | `0x2` | 1,952 bytes | 3,309 bytes | 16,000 | 6 |
| SLH-DSA-SHA2-128s | `0x0115` | `0x4` | 32 bytes | 7,856 bytes | 60,000 | 6 |

**Size of the signature field.** The signature of a user operation is at least the signature bytes of the table: 3,309 bytes for ML-DSA-65 and 7,856 bytes for SLH-DSA-SHA2-128s. The hybrid lab account (`labs/pq/aa/contracts/PqUserOpAccount.sol`) puts a 65-byte ECDSA signature before the ML-DSA-65 signature, so its field is 3,374 bytes. An account that holds no key in storage must also carry the key in the field: add 1,952 bytes or 32 bytes. The user operation grows by the same amount in the bundle calldata.

**Verify gas inside `verificationGasLimit`.** The call charges `baseGas + perWordGas * ceil(message / 32)` and never reverts for a bad signature or a wrong input length. It returns 0 in both cases. A message of 32 bytes (a user operation hash) costs 16,006 gas for ML-DSA-65 and 60,006 gas for SLH-DSA-SHA2-128s. The 116-byte message of the lab account (tag, chain id, account address, user operation hash) costs 16,024 and 60,024. These figures come from `pq_verify_list.rs`. `verificationGasLimit` must also cover the account code, the signature copy and the nonce and deposit work of the entry point. This repository does not measure that part.

**What `erc7562Tracer` shows for a verify call.** `crates/xone-rpc/tests/erc7562.rs` traces a `validateUserOp`-shaped account that does a `STATICCALL` to each verify precompile and to `ECRECOVER` (`0x01`), on revm and on evm2. The two engines give equal traces. Each precompile callee is a `STATICCALL` child frame with no opcodes and no error, and one `contractSize` entry of `{"contractSize": 0, "opcode": 250}`, the same entry as the `ECRECOVER` callee. There is no `extCodeAccessInfo` entry. The trace does not mark a callee as a precompile, and an empty address gives the same entry. A bundler that applies ERC-7562 rules must exempt the addresses of `eth_getPqPrecompiles` (as it exempts `0x01`) and must not treat `contractSize` 0 as proof that the callee is a precompile. The same test shows that a verify address on a row without the flag costs no gas, so a call to an unlisted address verifies nothing.
