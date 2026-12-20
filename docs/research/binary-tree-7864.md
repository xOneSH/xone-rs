# EIP-7864 unified binary tree

Status: library only (`crates/xone-state/src/bintrie.rs`). No state, header, sync or RPC path
uses it, and no network's behaviour changes. EIP-7864 is a Draft and is not scheduled for a
fork.

## Pinned text

`ethereum/EIPs` `EIPS/eip-7864.md` at `378d36bc69bcee7e1452abbb1ff09f728f825f9d` (24 Jun 2026).

## Built

| Piece | EIP section | Code | Check |
|---|---|---|---|
| Node kinds and insert (fewest internal nodes between stems, MSB first) | Tree structure | `BinaryTree::insert`, `get` | roots against the reference code |
| Merkelization (internal, stem, leaf, empty; 64 zero bytes hash to zero) | Node merkelization | `BinaryTree::root()` | 208 roots from the EIP's reference code (8 named trees, 200 seeded random trees) |
| Hash (BLAKE3 in every version of the text, which says it is not final) | Node merkelization | `hash` | the same vectors |
| `chunkify_code` | Code | `chunkify_code` | 5 code vectors from the reference code |
| Basic-data leaf layout | Header values | `basic_data` | layout test |

The vectors are in `conformance/vectors/eip-7864/tree.json`: 8 named trees, 200 seeded random
trees (shared stems, one-bit siblings at random depths, zero values, overwrites) and 5 code cases.
`gen.py` beside it extracts the three Python blocks ("Tree structure", "Node merkelization",
"Code") from a copy of the pinned text (CC0, sha256-checked) and executes them as written, with
exactly these additions: the two bit helpers `_bytes_to_bits` / `_bits_to_bytes` (most
significant bit first, as the text says), the module-level `_hash` / `merkelize` attached to
`BinaryTree` as methods, the escaped `b'\\x00'` in `chunkify_code` read as one zero byte, and the
imports and `bytes32` alias the blocks name.

## Not built, and why

The pinned text cannot be implemented as written past the tree itself:

1. **Key derivation is inconsistent.** `get_tree_key(storage_type, tree_position, sub_index)`
   returns 1 + 32 + 1 = 34 bytes for header keys and 1 + 64 + 1 = 66 bytes for main storage,
   so stems are 33 or 65 bytes. The merkelization hashes `stem || 0x00 || hash` and accepts
   only 32- or 64-byte inputs, which fits a 31-byte stem only. Running the reference code on a
   key from its own `get_tree_key` fails its length assertion.
2. **The storage function uses undefined names** (`STORAGE_OFFSET`, `chunk_id`), and the
   constant table (`CODE_CHUNKS_IN_HEADER = 16`, `STORAGE_CHUNKS_IN_HEADER = 4`) disagrees with
   the prose (first 128 code chunks, first 64 slots in the account stem).
3. **The hash is not final.** BLAKE3 is a placeholder; Keccak and Poseidon2 are named.

Without a key derivation there is no defined mapping from MPT accounts, code and slots to tree
keys, so an MPT-to-binary migration or a state backend would have to invent one. Both wait for a
decision (recorded on the tracking issue):

- (A) follow an earlier, self-consistent draft for experiments only: the stem is
  `BLAKE3(address32 || tree_index as 32 bytes)[:31]` (`get_tree_key`), with `tree_index`
  little-endian in `e8d60568`..`64180327` and big-endian in `ca51874f`, so the draft has to be named;
- (B) wait for the EIP text to fix `get_tree_key`, then build against that;
- (C) change the merkelization to accept the current key lengths, which would be our own rule.

## Design for when a key derivation is fixed

- **Storage in xone-db:** one table keyed by the 31-byte stem, holding a 256-bit presence map and
  the set values, plus a table of internal-node hashes keyed by bit path. A stem update rewrites
  one row and the hashes on its path.
- **Conversion:** EIP-7612 overlay (new writes to the tree, reads fall back to the frozen MPT,
  a fixed number of MPT leaves moved per block), driven from the flat account and storage
  tables, which already iterate in key order.
- **Effect elsewhere:** snap/2 and BAL catch-up need a tree-range proof format; `eth_getProof`
  needs a binary proof shape; witnesses (`debug_executionWitness`, EIP-8025 inputs) carry stem
  rows and sibling hashes instead of RLP nodes.
- **Measurement plan:** witness bytes per block against the MPT witness, on replayed mainnet
  ranges, after the tree is wired to a key derivation. No size claim before that.

## Prior art

Alt Research's eth2030 has a binary-trie library (`alt-research/eth2030` `pkg/trie/bintrie`,
LGPL-3.0). It was read for comparison only; no code was copied.
