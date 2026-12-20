# Design note: a wallet-scale partial stateful node for Ethereum networks

Date: 16 Dec 2026. Status: proposed design. No code yet.

## Goal

A run mode, Ethereum networks only and experimental, that keeps only the accounts and storage slots
its users read, proves each against a header the beacon light client verified, follows the chain by
applying EIP-7928 block access lists to the keys it holds, and serves a wallet subset of JSON-RPC.
Rule from the issue: a lying peer may stall the node but must never make it serve a wrong value.

## Parts xOneRS already has (SOURCE-READ)

| Part | Where |
| --- | --- |
| Verified finalized headers without a consensus client | `--beacon.light`, `--beacon.checkpoint` (`bin/xone/src/flags.rs`), `crates/xone-node/src/services/beacon_follow.rs` |
| Header field `block_access_list_hash` | `crates/xone-primitives/src/header.rs` |
| Block access lists (EIP-7928) | `crates/xone-executor/src/bal.rs` |
| eth/71 `GetBlockAccessLists` | `crates/xone-net/src/eth/codes.rs` |
| Snap range proofs | `crates/xone-snap` |
| `eth_getProof` (serving side) | `crates/xone-rpc/src/eth.rs` |

## Design

1. **Mode and refusals.** A flag `--mode partial` (name open). Refused on any XDC chain id and with
   any flag that needs full state (mining, `--syncmode full` or `snap`, archive, the txpool serving
   side). Datadir marked so a partial datadir is never opened as a full one.
2. **Trust root.** Only headers from `beacon_follow` (finalized, sync-committee checked). The node
   answers `latest` with the newest verified header; it never answers for an unverified head.
3. **Key store.** A small MDBX table: `(address)` -> account RLP and `(address, slot)` -> value, each
   with the block number it is valid at. A key enters only through a proof verified against that
   block's state root.
4. **First touch.** A wallet read of a key not held fetches it with a proof at the newest verified
   root: snap `GetAccountRange` / `GetStorageRanges` with a one-key range, or `eth_getProof` from a
   configured untrusted RPC. A proof that does not verify is dropped and the peer scored down; the
   read waits or fails, it is never answered from unproven data.
5. **Follow.** For each new verified header, fetch its block access list over eth/71, check
   `keccak256(rlp(bal)) == header.block_access_list_hash`, then apply the post-values of held keys
   only. A key the list does not mention is unchanged by construction. A missing or mismatching list
   stalls the follow; held keys are then marked stale and served only with their block number.
6. **RPC subset.** `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt`,
   `eth_call` and `eth_estimateGas` (missing keys are fetched with proof first, then the call runs on
   the held keys), fee methods from verified headers, `eth_sendRawTransaction` (forwarded), and
   receipts of transactions this node sent (verified against the receipts root of their block). Every
   other method gets one fixed error: "not served in partial mode".

## Open questions (owner or upstream)

- The flag name and whether the mode ships in the main binary or behind a cargo feature.
- Code: held code is verified by its hash; is a size cap needed for phone-class devices?
- Block access lists before Amsterdam do not exist; the mode needs an Amsterdam-active chain.
  Hoodi qualifies; mainnet only from Amsterdam.
- Peer supply: few public peers may serve eth/71 `GetBlockAccessLists` at first. A fallback to an
  untrusted RPC for the list is safe (the hash check covers it) but needs a config surface.
- EIP-8440 (execution chain proofs, draft PR) as an optional second trust layer: tracked, not used.

## Steps after this note

1. Tests first: proof verification of one account and one slot against a fixed state root; a
   block access list hash check; "apply only held keys" over a recorded list.
2. Key store and first-touch fetch, offline against fixtures.
3. Follow loop on a devnet, then a Hoodi run on a fleet host with numbers (time to ready, disk,
   memory, requests per block) recorded with the date.
