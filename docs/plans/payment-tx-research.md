# Research: payment transaction features for XDC (#2596, GAP-0507)

Status: **research only.** Nothing here is active on any XDC network. Every feature below changes
consensus, so geth-XDC (the canonical client) and the XDC core team must agree before any
activation. xOneRS ships nothing here alone. Chain IDs 50 (mainnet) and 51 (Apothem) are out of
scope for the prototype.

Sources: tempoxyz/tempo at `4f16765b` (Apache-2.0 OR MIT; read for behaviour only, no code copied):
[TIP-0001](https://github.com/tempoxyz/tempo/blob/4f16765bc4772f4d58ffb14deeff713aaa99401e/tips/tip-0001.md)
(Tempo transaction),
[TIP-1009](https://github.com/tempoxyz/tempo/blob/4f16765bc4772f4d58ffb14deeff713aaa99401e/tips/tip-1009.md)
(expiring nonces),
[TIP-1093](https://github.com/tempoxyz/tempo/blob/4f16765bc4772f4d58ffb14deeff713aaa99401e/tips/tip-1093.md)
(five-minute window),
[TIP-1045](https://github.com/tempoxyz/tempo/blob/4f16765bc4772f4d58ffb14deeff713aaa99401e/tips/tip-1045.md)
(payment classification), and
[`tt_2d_pool.rs`](https://github.com/tempoxyz/tempo/blob/4f16765bc4772f4d58ffb14deeff713aaa99401e/crates/transaction-pool/src/tt_2d_pool.rs).
The xOneRS paths cited are on `main`.

## What XDC has today

- **TRC21 token fees** (#337): the issuer of a registered TRC21 token pays the fee in XDC, which
  is debited from the issuer's deposit in the TRC21 issuer contract (`trc21IssuerSMC`, chain spec
  `trc21_issuer` in `crates/xone-chainspec/src/lib.rs`). The pool prices these transactions
  separately (`crates/xone-builder/src/txpool/pending.rs`, `queued.rs`). This is a narrow form of
  sponsorship: per token contract, not per transaction, and with no fee-payer signature.
- **EIP-7702** (type 4, `crates/xone-executor/src/tx.rs`), where the fork that carries it is
  active: an EOA delegates to contract code. With a batching or paymaster contract this gives
  batches and sponsorship at the application layer.
- **ERC-4337** needs no protocol support. It works wherever the EntryPoint is deployed, at the
  cost of bundlers and higher gas.
- **One nonce per sender**, no validity window. The pool's only expiry is the queue lifetime for
  non-executable transactions (`txpool/evict.rs` `evict_expired`, `--txpool.lifetime`); pending
  transactions never expire.

## Feature by feature

| Feature (Tempo) | Behaviour | Closest on XDC | Gap |
|---|---|---|---|
| Call batch (`calls: Vec<Call>`, TIP-0001) | Calls run atomically in one transaction; all or nothing | 7702 + a multicall contract; 4337 `executeBatch` | No native batch: costs a contract call and a delegation |
| Fee payer (`fee_payer_signature`, TIP-0001) | A second secp256k1 signature commits to the transaction; the payer's balance pays gas | TRC21 issuer pays (per token); 4337 paymaster | No per-transaction sponsor on plain transfers and calls |
| Nonce keys (`nonce_key`, TIP-0001) | Key 0 is the account nonce; keys ≥1 are independent sequences stored in a nonce precompile (`keccak(addr, key)` slots) | One sequence; senders use many EOAs | A payout service cannot send in parallel from one address |
| Validity window (`valid_after`, `valid_before`) | Valid only between two timestamps | None | No scheduled or self-expiring transactions |
| Expiring nonces (TIP-1009, TIP-1093) | Replay protection by transaction hash, inside a window of 30 s (TIP-1009), later 5 min (TIP-1093), in a circular buffer sized for TPS × window | None | No nonce-free submission |
| P256 / WebAuthn keys (TIP-0001) | Passkey signatures (type 0x01 P256, 0x02 WebAuthn) derive the address | secp256k1 only (P256 verification only as a contract, if one is deployed) | No passkey accounts |
| Payment lane (TIP-1045) | A transaction is lane-eligible when every call matches an allow-list of target, selector and ABI shape; the lane has its own gas budget | None; XDC blocks have one gas pool, plus special transactions to system contracts | No reserved capacity for payments |

## Changes each feature needs

| Feature | Consensus | Pool | RPC / wallet |
|---|---|---|---|
| Call batch | New EIP-2718 type, intrinsic gas per call, receipt with one status, trace shape | Size and gas limits for the call list | `eth_sendRawTransaction` decodes the new type; receipts and traces show the calls; wallets build the type |
| Fee payer | Signature domain separation (the payer signs a different hash from the sender), balance checks against the payer, refunds to the payer | Admission checks the payer's balance; replacement and eviction account against the payer as well as the sender | `eth_signTransaction` for two signers; a field in transaction objects |
| Nonce keys | Nonce storage per (address, key), probably a system contract on XDC as on Tempo; gas schedule for new keys | Ordering per (sender, key); per-sender limits across keys (see notes) | `eth_getTransactionCount` with a key; wallets choose keys |
| Validity window | The block timestamp is checked against both bounds | Not-yet-valid transactions are held; expired ones are evicted at the head timestamp | Fields in transaction objects |
| Expiring nonces | Hash-seen set with bounded size, cleared by time; deterministic across clients | Eviction by time; no nonce gaps | No nonce to fetch |
| P256 / WebAuthn | Signature type, address derivation, verification gas; a new precompile or native verifier | Signature-type checks at ingress (WebAuthn data up to 2 KiB) | Signers and wallets support passkeys |
| Payment lane | Allow-list as consensus data; the block gas split between lanes; XDPoS block validity checks the split | Separate lane queue and selection | Classification shown in `txpool_*` |

## Pool design notes

**Nonce lanes.** Key pending and queued lists by `(sender, key)`, not by sender. Each lane is
nonce-ordered like today's per-sender list (`txpool/list.rs`). Limits:

- `accountslots` and `accountqueue` count across all lanes of a sender, so lanes do not multiply
  a sender's share;
- a new cap on lanes per sender (Tempo's 2D pool is a separate structure for the same reason);
- a lane with a gap stays queued without blocking the sender's other lanes;
- replacement (price bump) works within one lane.

Eviction picks the cheapest lane head of the sender before touching other senders.

**Time-based expiry.**

- Hold a transaction whose `valid_after` is ahead of the head timestamp in the queue, never in
  pending.
- Evict on each new head any transaction whose `valid_before` is at or before the head
  timestamp; a heap ordered by `valid_before` makes this O(log n) per removal.
- For expiring nonces, the pool keeps the same hash-seen set as consensus, for the window only,
  and refuses a hash already seen.
- Bound the window (TIP-1093 settled on five minutes) so the set stays small. On XDC's 2 s
  blocks, 5 min is 150 blocks.

## Draft XIP (research): sponsored batch transaction

The smallest useful set for payments on XDC is a **batch with an optional fee payer and a
validity window**. It does not include nonce keys, expiring nonces, passkeys or payment lanes:
those need more consensus state or a gas-pool change.

- **Type:** a new EIP-2718 type (byte to be assigned with geth-XDC).
- **Fields:** `chain_id, nonce, max_priority_fee, max_fee, gas_limit, calls[(to, value, data)],
  access_list, valid_after?, valid_before?, sender_sig, fee_payer?, fee_payer_sig?`.
- **Sender signature:** covers every field except the fee-payer signature, with `fee_payer` set
  to zero when the sender lets anyone sponsor.
- **Fee-payer signature:** covers the sender's signing hash plus the payer address under a
  separate domain byte, so neither signature can be replayed as the other.
- **Execution:** calls run in order with one gas budget. Any revert reverts all calls. Gas is
  charged to the fee payer when present, else to the sender, and the refund goes to whoever paid.
- **Validity:** the block timestamp must be ≥ `valid_after` and < `valid_before`.
- **Intrinsic gas:** base 21000 + 2600 per call + calldata cost (numbers to be benchmarked).
- **Interaction with TRC21:** none. TRC21 fee rules apply only to legacy and dynamic-fee
  transactions, as today.
- **Activation:** a named fork block in the chain spec. Never on chain 50 or 51 without geth-XDC
  implementing the same rules.

## Devnet-only prototype plan

1. A chain-spec flag (custom genesis only) enables the type. `ChainSpec` refuses the flag when
   `chain_id` is 50 or 51, the same way other devnet-only switches are refused.
2. Decode and verify in `xone-executor`. Execute in `tx.rs` behind the flag.
3. Pool: hold not-yet-valid transactions in the queue and evict on `valid_before`; check the
   payer's balance at admission.
4. Benchmarks on a `--dev` chain:
   - pool admission per second for batches of 1, 10 and 50 calls;
   - block building time against the same calls sent as separate transactions;
   - state growth per transaction.
5. Report the numbers here. Then open a prototype issue for geth-XDC review. No mainnet or
   Apothem activation.
