# Hegotá devnet-0 same-address leanSPHINCS wallet campaign

**Status: lab, Ethereum profile, one wallet. No XDC claim. Run of 13 Dec 2026 ): ten of ten stages PASS and five of five EIP-7851 negative scenarios PASS on the xOneRS build of main with this change. 24 of 24 blocks and 26 of 26 receipts match between two xOneRS nodes on separate databases and one independent execution client. Open rows are listed under *Open*.** This note records one run. It does not change a verifier, a node, a chain profile or a runner.

## Pins

| Input | Value |
|---|---|
| EIP-8141 | `2a8d5a46` |
| EIP-7851 | `7620737a` |
| EIP-8151 | `78597b80` |
| leanSPHINCS | `ethereum/lean-sphincs@e03316d` |
| Genesis base | the system contracts of `tests-hegota-devnet@v0.1.0` (see `labs/pq/testdata/same-address-wallet/README.md`), Bogota from block 0, chain id 1 |
| xOneRS source | main with this change, release build, executable SHA-256 `57060debfcfabf7c0c39481b9294a86159c73544cf74f13d8ca6aa534937d102` |
| Earlier run | an earlier build, executable SHA-256 `f02bb23b000722afb6a50acc6e36e7b789cc411c158aa0e0e2ed1e42590c6e3d`: same plan digest, same verdicts, the same 24 block hashes and state roots |
| Independent client | pinned build `94a7e8fa` (12 Dec 2026), executable SHA-256 `68ca3f9479321bb6afd8fb8a6ab9174b7dbb124b35ef44d3c91580b7c218850a` |
| Plan | `labs/pq/tests/same_address_wallet.rs` `write_plan`, SHA-256 `b36a0cbf29e6caac687f18c64274ba7f137008c72939e69cada171871fe49ac2` |
| Genesis hash | `0x2b68c096dc36b53cfd9b1d0299b428507cc6d3a44a65c539c28bae3903d3f83b`, state root `0x51c7e0dc96dc7896e5a40d5d95e997dce72810e642af0f01ba50fb554be8cd0c` (same on all three nodes) |
| Wallet runtime | 346 bytes, keccak256 `0x4065cda2946023183424c951dd8b78f77cfea6886faeeec403a57e4e0b951564` |

Raw record: `labs/pq/results/2026-12-13/same-address-wallet/receipt-summary.json` (every submission, pool verdict, receipt status, block hash, state root, receipts root and readback).

## How it ran

`labs/pq/e2e/same_address_wallet.py run` starts three loopback nodes (no peers, temporary data directories) from one genesis. Node A takes every transaction through HTTP RPC and its pool, and builds every block through Engine `forkchoiceUpdated`, `getPayload` and `newPayload`. Node B is a second xOneRS node on its own database and imports A's payloads. Node R is the independent client and imports the same payloads. After each block the driver compares block hash, state root, receipts root and every receipt (status, gas, logs) on all three nodes, then reads the business values (balances, allowances, nonces, key slots, code) from all three.

## Stages

| Stage | Result | What the run showed |
|---|---|---|
| 1 Migrate | PASS | One ECDSA call from the delegated account to itself stored both key words and ran `SETSELFDELEGATE`; code went from `0xef0100 || INIT` to `0xef0101 || WALLET`; ether and token balances unchanged apart from the fee. |
| 2 Pay | PASS | 1 ether and 100 tokens paid with a leanSPHINCS proof frame. |
| 3 Allowances | PASS | 50 approved, 30 spent through the consumer, 21 more reverted (receipt status 0), 20 left. |
| 4 Rollback and fees | PASS | A batch whose last operation reverts changed nothing; the SENDER frame status is 0; the nonce moved and the fee was charged. |
| 5 Rotate | PASS | Primary 1 to 3 and recovery 2 to 4. Old primary and old recovery keys refused (VERIFY frame failed); code stays `0xef0101`. |
| 6 Restart, recover | PASS | Node A restarted mid-flow: same head, nonce, keys. Recovery key 4 set primary key 7; key 3 then failed, key 7 worked. |
| 7 Sponsorship | PASS | A sponsored sweep left the wallet at zero ether; the sponsor paid. With zero ether and no sponsor the transaction is refused; a proof by the sponsor alone does not authorize the wallet's assets; a sponsored token payment worked and the sponsor's token balance stayed 0. |
| 8 Foreign wallet | PASS | A valid claim by key 6 was refused by this wallet and, with key 6 named in the VERIFY data, still refused. Key 6 does authorize its own wallet (control). |
| 9 Reorg | PASS | The same signed bytes were in block X and in block Y (different hashes); the receipt is in Y; the replay is refused; the nonce moved once. |
| 10 Old key | PASS | The retired key is never included for ordinary transactions; an EIP-7702 authorization by it is skipped; `ecRecover` gives no output for the account in a permit-style call, while a key-only control account still permits. |

## Negative controls

- **Control 1** (`HASCLAIM` alone, key taken from the frame data): a build with that flaw is drained by key 6; the real wallet refuses the same transaction with `NO_CLAIM`. It fails at the intended check.
- **Control 2** (no re-entry lock): the mutant accepts a call from itself inside its batch; the real wallet reverts it with `REENTRY` (SENDER frame status 0, fee charged). It fails at the intended check.
- **H0-7851-01** reverted stealth sweep: the sweep and the pending update rolled back, the account kept `0xef0100` and its ECDSA key still works. **H0-7851-02** without the revert: the account ended at `0xef0101 || WALLET`; its next ECDSA transaction is never included. **H0-7851-03**: a wallet that authorizes only through `ecRecover` of its own key cannot move 1 ether (expected failure of that pattern, not a client bug).
- Byte-identical rebuild: `wallet_rebuild_is_byte_identical`.

## Deferral rule

`classify_submission` has its own unit tests (changed nonce is a deferral; unchanged nonce, cryptographic, policy, transaction-ID failure and a missing fresh read are failures). The reorg stage hit it on a real race: node B imported block X, then the same bytes were sent to B; the pool said `nonce too low`, the fresh read showed the nonce changed from 12 to 13, the driver recorded a deferral and reconciled it against block X.

## Observations

1. **Frame-transaction fee.** The payer's balance fell by the full `max_fee` (10^13 wei) in every frame transaction, while `gasUsed x effectiveGasPrice` of the receipt is lower (for example 9,064,036,107,744 against 10,000,000,000,000 in stage 2). All three nodes agree on the balance, so this is not a divergence between clients. The driver checks that the charge lies between the receipt fee and `max_fee` and records the charge. Whether the spec settles the difference elsewhere is not decided here.
2. **Retired key at the pool.** On the Ethereum profile the pool accepted ECDSA transactions from the retired account (`T10a`, `H02b`); no block included them on any node. EIP-7851 is enforced at block validation and in the builder. The pool check `refused_as_retired` is off on Ethereum rules. No code was changed here.
3. **Sponsor code.** The public pool refuses a storage read outside the sender in a VERIFY frame, so the sponsor holds its key word as an immediate in its code.
4. **State gas.** A SENDER frame that creates an account needs state gas for it; the plan funds the vault with 1 wei at genesis instead of budgeting that gas.

## Open

- Restart covers node A (the builder) only; nodes B and R were not restarted.
- Two runs on two xOneRS builds (same plan, same block hashes). No fault injection beyond the listed negative scenarios.
- The runs used release builds through the RPC, pool and Engine path; no shipping release profile or release-tree artifact was exercised.
- No public network, no consensus-layer client, no official devnet participation, no proof aggregation, no wallet UI. No XDC network (50, 51, 5051) read or wrote anything.
- The independent client is a separate code base. Nothing here audits the scheme, the verifier or the wallet, and nothing here is a security claim.
