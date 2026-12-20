# Sibling fixture

`blocks.jsonl.gz` has 66 lines `{"n": i, "raw": "<block RLP hex>"}`:
- lines 0 to 64: blocks 0 to 64 of one chain, ending in block 64 of round 34;
- line 65: block 64 of round 35, the sibling. It has the same parent (block 63, round 33) and a QC for 63.

`genesis.json.gz` is the chain's genesis (chain id 4747, V2 from block 30, epoch 30, four masternodes).

Used by `tests/sibling.rs`, `tests/follow.rs` and `src/services/chain.rs` (`a_sibling_new_block_waits_for_the_import_gate`).

## How it was recorded (6 Dec 2026)

The chain is the Gate D devnet (`ops/devnet/gate-d.sh up`): three geth-XDC validators at `conformance/PIN`
(`6fc8e8c2`), xone `x` (masternode 0), and a follower. It was started from main with two changes:

- `amsterdamBlock` is removed from the generated genesis. From Amsterdam on, geth-XDC writes the optional header
 fields that xone's `unsealed_fields` refuses. That disagreement is tracked separately. Without Amsterdam, every header has only
  `BaseFee` as an optional field.
- A geth that loses the V1 race at block 2 or 3 (all validators leave the halted-tip wait at the same time) never
  reorgs. It was put back on the chain with `debug_setHead 0x1` before block 30.

The round-34 leader (a geth, found as the sealer of block 60 = round 30) was cut from every peer just after
it imported block 63 and before it sealed 64. It sealed its own block 64 of round 34 with no peers. The other
three timed round 34 out, and the round-35 leader sealed the sibling. Lines 0 to 64 come from the cut node's
`debug_getRawBlock`, and line 65 from a connected node. The validator keys stayed in the scratch work directory.
