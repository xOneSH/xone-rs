# qnet-verify (lab tool)

A lab tool, not part of the node. It lives in the `pq-lab` crate, and `bin/xone` does not depend on it (`labs/pq/tests/no_ship.rs`). It makes no performance or security claim.

For QNet (chain 5051) blocks, it checks the ML-DSA-65 half of the block seal and of each QC signature in the header's extra data. It uses only public data from read-only JSON-RPC calls. It holds no private key and needs none.

## Usage

```
cargo build -p pq-lab --bin qnet-verify
qnet-verify --rpc https://5051.xone.sh 28059 28058     # given blocks
qnet-verify --rpc https://5051.xone.sh --last 10       # the 10 latest blocks
qnet-verify --rpc URL --capture FILE BLOCK             # also save the RPC answers for one block
qnet-verify --fixture FILE                             # check a saved block offline
```

Exit code: 0 when every block passes; 1 when a block fails a check or cannot be read; 2 for a usage error or an unreadable fixture.

RPC methods used: `eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber` and `eth_getStorageAt` (registry address `0x…5051`). Calls are sequential, at least 400 ms apart, with at most 4 storage reads per batch. On HTTP 429 the tool waits and tries again. The first block of an epoch takes a few hundred storage reads (two record heads and 61 key words per key); later blocks of the same epoch reuse them.

## What it checks

The format is in `spec/consensus/pq-votes-qc-tc.md`, sections 3, 3.1, 4 and 6. The decoder, the signed bytes and the registry reader are written from that page, not taken from the node. ML-DSA-65 is checked with the `fips204` crate (the node uses `ml-dsa`). ECDSA recovery uses `k256` (the node uses libsecp256k1).

- Chain id 5051 and the QNet genesis hash.
- The header hash: `keccak256(rlp(header))` equals the block hash, so the fields that feed the seal hash are the block's own.
- Seal: the length is 3,374 bytes. The ECDSA half (low-S, `v` 0 or 1) recovers the signer over `keccak256(M')`, and the signer is the `miner` and a masternode of the epoch. The ML-DSA-65 half verifies over `M'` against the signer's `Seal` key in the registry.
- QC: the extra data decodes strictly. The QC certifies the parent block, and its gap number is the gap block of the parent's epoch. For each signature, the ECDSA half recovers a masternode and the ML-DSA-65 half verifies against that signer's `Vote` key. The distinct signers meet the 0.667 threshold.
- Keys: read from the registry storage at the post-state of the epoch's gap block, for the registry epoch `switch_block / 900`. The epoch-switch block is found from the rounds in the extra data. The masternodes come from its `validators` field.

A 65-byte classical seal or vote counts as a failure here, because it has no ML-DSA-65 half to check.

## What it does not check

- Anything that the RPC endpoint itself supplies: the tool trusts the endpoint for block contents, state and the masternode list. It does not check the state root, the chain of parent hashes back to genesis, or that the block is canonical.
- Timeout certificates, single votes and timeouts sent between peers: these are not in the header.
- Transactions, receipts, rewards and penalties.
- That the registry keys were registered under the contract's rules: the tool reads the stored keys as they are.
- Epochs before `pqConsensusBlock` (2700), which are classical, and chains other than QNet. The constants are QNet's: epoch 900, gap 450, threshold 0.667.
- Header fields it does not hash (for example a block access list hash): such a block is refused, not guessed.

## Test

`cargo test -p pq-lab --test qnet_verify` runs offline on `labs/pq/testdata/qnet-verify/block.json`, block 28059, captured with `--capture`. The captured block passes. One flipped bit in the ML-DSA-65 half of the seal, or of a QC signature, fails with `ML-DSA-65 half does NOT verify`.
