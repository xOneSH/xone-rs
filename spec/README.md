# xOne specification register

One page per rule that the Rust client must reproduce. The oracle is geth-XDC, not the legacy XDPoSChain: geth-XDC is the compatibility target, and where it differs from legacy XDPoSChain the page says so and the owner decides on chain history.

## The pin

Every `file:line` in this directory refers to `XDCIndia/go-ethereum` at

```
6fc8e8c2088b7f18264f5663036669d04fa7becf
```

The same SHA is in `conformance/PIN` (read by the exporter and `conformance/fetch-geth.sh`) and in `generated/forks.json` (checked by a chainspec test). Moving the pin means: change `conformance/PIN`, run `conformance/fetch-geth.sh`, run the exporter, review the diff of `crates/xone-chainspec/generated/forks.json`, and re-read every page for moved lines.

## Page format

- Title: the rule, in one line.
- **Rule**: what geth-XDC does, in short sentences.
- **Source**: `file:line` at the pin, one bullet each.
- **Networks**: which of mainnet (50), apothem (51), devnet (5551), devnet551 (551) it affects.
- **Rust**: the table row, `ChainSpec` method or test that represents it.
- **Legacy**: only if legacy XDPoSChain differs, or the page cannot tell.

A rule with no source line is not a rule. A value that a page states must come from `generated/forks.json`; pages do not carry copies of table values except in a quoted source comment.

## Pages

| Page | Rule |
| --- | --- |
| [fork-table](chainspec/fork-table.md) | what the generated table holds and how it is produced and checked |
| [unscheduled-sentinel](chainspec/unscheduled-sentinel.md) | `99_999_999_999` means declared but not scheduled |
| [custom-genesis](chainspec/custom-genesis.md) | the `config` block of a genesis file as a chain spec; the net2040 profile |
| [effective-istanbul-via-tipxdcx-cancellation-fee](chainspec/effective-istanbul-via-tipxdcx-cancellation-fee.md) | Istanbul and Petersburg fire at `TIPXDCXCancellationFee` |
| [eip1559-decoupled-from-london](chainspec/eip1559-decoupled-from-london.md) | the fee market, EIP-2929 and EIP-3860 follow `Eip1559Block` |
| [v2-config-by-round](chainspec/v2-config-by-round.md) | XDPoS v2 parameters are selected by round |
| [genesis-header](chainspec/genesis-header.md) | always-encoded XDC header fields and the genesis base fee |
| [non-parameter-switches](chainspec/non-parameter-switches.md) | every rule found at the pin that is not a plain `params` row |
| [account-leaf](state/account-leaf.md) | the XDC account RLP, its slim form and the secure-trie keys |
| [changesets](state/changesets.md) | whole-record changesets, the state of a retained block and side-branch execution |

### Chain manager (xone-sync)

| Page | Rule |
| --- | --- |
| [insert](chain/insert.md) | verify, execute on the parent's state, commit or store; no consensus read under the import lock |
| [fork-choice](chain/fork-choice.md) | the XDC choice, equal-height siblings, the stale-sibling head |
| [reorg-and-set-head](chain/reorg-and-set-head.md) | reorg by atomic unwind, the committed-block floor, `set-head` |
| [resume](chain/resume.md) | resume a consistent head or refuse with a typed error naming the missing record |

### Snap (xone-snap)

| Page | Rule |
| --- | --- |
| [messages](snap/messages.md) | the eight snap/1 messages, the RLPx offset, wide-balance slim accounts, response limits, the server and the Q15 bounds |
| [range-proofs](snap/range-proofs.md) | what a range must prove, when it is refused, healing and resume |
| [completeness](snap/completeness.md) | the pre-pivot headers, bodies, receipts and gap snapshots without which the sync is not complete |
| [pivot](snap/pivot.md) | `--syncmode snap` in the node: head minus 64, the anchor proof, the pin, what is downloaded and checked in which order |
| [preimages](snap/preimages.md) | xpre/1, the xOne-only preimage capability; snap sync needs an xOne peer

### Keys (xone-signer)
| Page | Rule |
| --- | --- |
| [keystore-v3](keys/keystore-v3.md) | geth keystore v3 files: scrypt and pbkdf2, MAC, address field, where xOne is stricter |
| [node-key](keys/node-key.md) | the devp2p `nodekey` file and why xOne never regenerates it on a read error |

### EVM (xone-evm)
| Page | Rule |
| --- | --- |
| [istanbul-rules-from-tipxdcx-cancellation-fee](evm/istanbul-rules-from-tipxdcx-cancellation-fee.md) | the Istanbul table starts at `TIPXDCXCancellationFee` |
| [eip1559-bundle](evm/eip1559-bundle.md) | EIP-2929, 3529, 2565, 3860, 3541 start together at `Eip1559Block` |
| [marker-opcodes](evm/marker-opcodes.md) | BASEFEE, PREVRANDAO, PUSH0 from `londonBlock` with Istanbul pricing |
| [prevrandao-keccak-of-block-number](evm/prevrandao-keccak-of-block-number.md) | PREVRANDAO is `keccak256(number)`; DIFFICULTY before London |
| [refund-cap](evm/refund-cap.md) | refund cap 1/2 until `Eip1559Block` |
| [calldata-price](evm/calldata-price.md) | 68 gas per non-zero byte before Prague; 5551 keeps 68 |
| [static-call-touch](evm/static-call-touch.md) | STATICCALL touches the callee from the Istanbul rules |
| [modexp-and-precompile-sets](evm/modexp-and-precompile-sets.md) | precompile sets per fork row; MODEXP without EIP-2565 |
| [pre-berlin-call-gas](evm/pre-berlin-call-gas.md) | call gas and the EIP-158 new-account charge |
| [fee-recipient](evm/fee-recipient.md) | fee to the coinbase, or to its owner after `TIPTRC21Fee` |
| [wide-balance](evm/wide-balance.md) | balances above 2^256 - 1 |
| [rewards-v1](consensus/rewards-v1.md) | V1 and V2 checkpoint window, count, flat payout, 90/10 split, parent-state holders |
| [rewards-v2-tiered-proportional](consensus/rewards-v2-tiered-proportional.md) | Reward 2.0 tiers, the float tier reward, fixed and proportional payout |
| [v2-bft-vote-path](consensus/v2-bft-vote-path.md) | V2 proposals, the voting rule with the lock QC, the vote pool, QC formation, the sibling vote |
| [v2-timeouts-and-syncinfo](consensus/v2-timeouts-and-syncinfo.md) | the round timer and its exponential schedule, timeouts and TC, SyncInfo origination and handling, seeding, minePeriod |
| [v2-forensics](consensus/v2-forensics.md) | two conflicting QCs make one proof with the id of `generateForensicsId` |
| [penalties-and-comeback](consensus/penalties-and-comeback.md) | V1 and V2 penalties, comeback windows, the switch-plus-one case |
| [header-verification-v1](consensus/header-verification-v1.md) | the order and content of the V1 header checks, seal and double validation |
| [header-verification-v2](consensus/header-verification-v2.md) | the order and content of the V2 header checks and the quorum certificate |
| [body-roots](consensus/body-roots.md) | body checks and the roots recomputed from body and receipts |
| [status62](net/status62.md) | eth/100 and eth/101 status: five fields, no ForkID, TD ranks only |
| [eth-versions](net/eth-versions.md) | versions 100 and 101, bare and request-id framing, message set and size caps |
| [bft-gossip](net/bft-gossip.md) | Vote, Timeout and SyncInfo: dedup, one delivery per peer, caps, scoring |
| [discv4-xdc-ping](net/discv4-xdc-ping.md) | discovery v4 with the XDC ping as packet type 5, no ENR |
| [eip-8408](net/eip-8408.md) | eth/73 indexed cell requests and `GetCells` serving, off by default (Ethereum EIP pin, not a geth-XDC rule) |
| [admission](txpool/admission.md) | the order of the pool's admission checks against the head, tier floor, wide balance |
| [special-txs](txpool/special-txs.md) | sign transactions: candidate pool authority (penalised included), price exemption, fast path to pending |
| [ordering-and-eviction](txpool/ordering-and-eviction.md) | replacement, queue, promotion, demotion, slot bounds, price heaps, expiry |
| [propagation](txpool/propagation.md) | broadcast, announce and fetch as pure functions; ADR-007 Q5 and Q6 intake |

### Sync (xone-sync)

| Page | Rule |
| --- | --- |
| [stages](sync/stages.md) | headers, bodies, senders, execution, finish: one durable checkpoint per stage, bounded windows, resume, unwind |
| [follow](sync/follow.md) | live follow at the tip: pushed blocks, announcements, gap fill, TD only ranks, caught up is hash equality |
| [import-export](sync/import-export.md) | geth block files in and out, byte-equal round trip, the offline commands |

### Draft (PQ)

Every page here is a DRAFT extracted from the design documents under `docs/pq/`. Fork rows: none assigned; not active on any network. geth-XDC has no PQ rule, so these pages have no geth-XDC source line; the XinFinOrg/XDPoSChain reference at `03a7b9fcc2f1` recovers vote signers with `ecrecover`. They are a text for a second client to implement and for review, not a record of behaviour that the oracle shows. Vectors exist as Rust tests only; a JSON export with the oracle commit is not done.

| Page | Rule |
| --- | --- |
| [pq-votes-qc-tc](consensus/pq-votes-qc-tc.md) | PQ vote, timeout, QC and TC byte layouts, signing domains, hybrid signature encoding (65 + pq_sizes), low-S and v rules, strict decode and failure results |
| [pq-registry](consensus/pq-registry.md) | the role-key registry predeploy `0x...5051` (devnet genesis only): record layout and slots, roles 0 to 3, validity, revoked versus no key, fail closed on an unknown id; register, rotate and revoke by the pinned devnet contract (V-B10 to V-B13) |
| [pq-tx](execution/pq-tx.md) | the PQ transaction type `0x50` (provisional): envelope, modes, signing bytes, account registry of the devnet slice, validity and failure results |
