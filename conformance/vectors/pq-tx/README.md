# Type 0x50 vectors from a second implementation

`node-0x50.json` holds type `0x50` transactions and controls built by an independent JavaScript implementation, from seeded test keys (alice, bob, carol), for chain 5051. It has no live-chain data. Each entry gives the raw bytes, the expected outcome and the hashes that implementation computed: signing digest, `keccak256(M_c)`, `keccak256(M')` with `M' = M_c || sender`, full hash and sender.

`crates/xone-executor/tests/pq_node_vectors.rs` checks the bytes and hashes and runs the flow: registration, mode 1, every refused case, the front-run copy, the 0x89 case and the state-gas controls. It runs on a devnet spec and on the QNet spec with a `pqTxBlock` row.
