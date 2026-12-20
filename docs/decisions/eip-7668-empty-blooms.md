# Decision record: EIP-7668 empty blooms, what blocks the devnet row

Date: 16 Dec 2026. Status: proposed (needs owner review).

## State

- Status row for EIP-7668: [EIP status table](../spec/eip-status.md). EIP-7745 keeps its "not now" row.
- Inventory of every bloom read and write: [bloom read and write inventory](../research/logs-bloom-inventory.md).
- EIP-7668 is Stagnant and listed under "Considered for Inclusion" in EIP-8081 (read on master,
  16 Dec 2026). `hegota-devnet-0` lists it out of scope.

## Why the devnet row is not built yet

1. **The text is ambiguous about the encoding.** It says the block and receipt blooms are "required to
   be empty (ie. 0 bytes long)". Read literally, the header field becomes the empty byte string
   (`0x80`) instead of 256 bytes, which changes the header codec, the block hash, the receipt
   encoding inside the receipts root, the Engine API payload (`logsBloom` is decoded as exactly 256
   bytes), the Era1 and stateless header paths and the CL payload header SSZ. Read loosely ("empty"
   as 256 zero bytes), only the computed value changes. The two readings give different block hashes,
   so a devnet built on the wrong one cannot join any other client's devnet.
2. **The log query must change with the row, not after it.** `get_logs` and `get_logs_with_proof`
   (`crates/xone-rpc/src/eth.rs`) skip a block whose header bloom does not match the filter. Under an
   empty bloom that skip would drop every block outside the log index and return wrong (empty)
   results. With the row, the bloom test must be bypassed for blocks at or after the row and those
   blocks read through the log index or their receipts. That is a correctness rule for the same
   change, not a later optimisation.

## Open (owner decisions)

- Which reading to build (0-byte field, or 256 zero bytes), or wait until a devnet or the EIP text
  fixes it. Recommended: wait for a devnet spec that names it; if building early, the 256-zero-byte
  reading (no codec change), labelled as ours.
- Whether the comparison test "results with and without blooms" should run on a replayed real chain
  range (needs a fleet datadir) or on a synthetic chain in the RPC test harness.
