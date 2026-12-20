# Decision record: EIP-7864 binary tree shadow root and EIP-4762 gas, what to build first

Date: 16 Dec 2026. Status: proposed (needs owner review; the open choices are listed under "Open").

## Decision

1. Consensus stays on the MPT. Nothing in this issue changes a header, a state root, a fork id or a
   gas price on any network, built-in or devnet, until an owner decision says so.
2. The first code step is a **shadow root**: compute the EIP-7864 root of the post-state next to the
   MPT root, per block, behind an off-by-default devnet switch, and log or export it. It has no
   consensus effect, so a wrong hash or key choice costs nothing but a re-run.
3. That step is **blocked on one upstream gap**, recorded below: the key derivation of the EIP text
   does not produce keys the merkelization accepts. The shadow root is not built until the owner
   picks one of the options in "Open" (or upstream fixes the text).
4. EIP-4762 gas is **not** built now. Its access events are keyed by the tree layout (`sub_key`,
   `leaf_key`), so it inherits the same gap, and it changes gas in every opcode that touches state on
   both engines (revm and evm2). It follows the shadow root, behind its own devnet row, never on a
   built-in network.
5. The hash stays BLAKE3, as `crates/xone-state/src/bintrie.rs` has it, behind its one `hash`
   function. The EIP text read on 16 Dec 2026 still says the hash is not final (Keccak and Poseidon2
   named) in one place and calls BLAKE3 final in another; the code changes one function when it
   settles.

## What xOneRS has (SOURCE-READ)

- `crates/xone-state/src/bintrie.rs`: the tree (insert, get, root), `chunkify_code`, `basic_data`;
  vectors in `conformance/vectors/eip-7864/tree.json` from the EIP's reference code at
  `378d36bc`. Its header says no state, header or consensus path uses it.
- `crates/xone-rpc/src/stateless_input.rs`: the MPT stateless input (the witness the size
  comparison would be measured against).
- No EIP-4762 code anywhere in `crates/` or `bin/`.

## The upstream gap

`get_tree_key(storage_type, tree_position, sub_index)` in the EIP text (pin `378d36bc` and master as
read on 16 Dec 2026) returns `1 + 32 + 1 = 34` bytes for header keys
(`get_tree_key(HEADER_SUBTREE, hash(address), ...)`), while the merkelization only accepts a 31-byte
stem plus a 1-byte sub-index (the stem node hashes `stem || 0x00 || root` into 64 bytes). The
storage-slot function also uses an undefined `STORAGE_OFFSET` and `chunk_id`. A client must choose
how to map these to 32 bytes; two clients that choose differently get different roots.

## Open (owner decisions)

- **Key derivation** for the shadow root. Options: (a) truncate `storage_type || tree_position` to 31
  bytes as the stem (keeps the EIP's subtree split, drops the last byte of the hash); (b) use
  `hash(storage_type || tree_position)[..31]` as the stem (one more hash, uniform stems); (c) follow
  whatever geth's or another client's binary-tree branch does, so shadow roots compare across
  clients. Recommended: (c) once a second client publishes roots, else (a), labelled as ours.
- Whether the shadow root is worth building before EIP-7864 is on a fork list (it is Draft; the
  Hegota list, EIP-8081, does not schedule it as read on 16 Dec 2026).
- Whether a witness-size report (binary versus MPT) needs a real-chain replay (a fleet run on
  stored blocks) or a synthetic state is enough.

## Acceptance checks

Shadow root per block on a devnet, an MPT-to-binary conversion for a devnet genesis, EIP-4762 gas
behind a devnet row with vectors, and a recorded witness-size comparison. None of these is done; all
wait on the key derivation choice above.
