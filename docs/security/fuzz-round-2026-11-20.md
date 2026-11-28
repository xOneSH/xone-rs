# Fuzzing round, 2026-11-20 (XOR-AUD-05)

Built from `main` as it was when the run started (17:42, UTC+4, 2026-11-20). Toolchain nightly, ASan, `ci/fuzz-nightly.sh 420` with two targets in parallel on a shared 8-core box (load average 16 at times, so the run counts are lower than an idle run would give). Every target ran 420 s from the committed seed corpus.

| Target | Runs | Features (ft) | Corpus | Files hit | Lines hit in them |
|---|---:|---:|---|---:|---|
| bootstrap_pins | 27,688,969 | 1038 | 338 units, 47Kb | 1 | 17/174 (10%) |
| consensus_cert | 45,163,566 | 1073 | 190 units, 3223b | 1 | 82/186 (44%) |
| consensus_header | 125,553 | 1936 | 197 units, 13196b | 4 | 332/1183 (28%) |
| engine_payload | 10,169,944 | 5156 | 1611 units, 316Kb | 2 | 60/1178 (5%) |
| enr_record | 60,877,642 | 510 | 190 units, 5146b | 1 | 52/555 (9%) |
| enrtree_entry | 24,515,012 | 852 | 191 units, 24Kb | 1 | 79/555 (14%) |
| era1_read | 64,716,262 | 392 | 86 units, 13777b | 1 | 43/316 (14%) |
| genesis_json | 17,473,475 | 6466 | 1845 units, 493Kb | 1 | 33/250 (13%) |
| keystore_decrypt | 26,872,644 | 5676 | 2607 units, 233Kb | 1 | 16/230 (7%) |
| mdbx_codec | 14,860,903 | 4188 | 996 units, 304Kb | 4 | 317/1564 (20%) |
| net_bft | 19,898,948 | 1214 | 253 units, 70Kb | 3 | 88/1311 (7%) |
| net_chain | 60,586,984 | 1818 | 442 units, 6611b | 2 | 279/632 (44%) |
| net_status | 30,700,579 | 1266 | 457 units, 9045b | 3 | 85/763 (11%) |
| pooled_hashes | 85,275,485 | 628 | 182 units, 2186b | 1 | 57/69 (83%) |
| primitives_decode | 41,052,227 | 1448 | 393 units, 9651b | 2 | 36/246 (15%) |
| rpc_params | 17,506,785 | 6816 | 1940 units, 260Kb | 1 | 177/236 (75%) |
| snap_messages | 84,863,595 | 1053 | 231 units, 2858b | 1 | 175/314 (56%) |
| txpool_add | 285,743 | 2867 | 387 units, 9129b | 11 | 599/2676 (22%) |

Result: no crash, no timeout and no out-of-memory in 18 of 18 targets. libFuzzer saved one `slow-unit` for `consensus_header` (27 s); it runs in 0.07 s when replayed, so it was a stall of the loaded box and not an input.

Added in the same pass: `net_discv4` (1,784,762 runs in 300 s, clean; XOR-INT-46) and `txpool_special` (165,230 runs in 300 s, clean; XOR-INT-36). Both ran after this table was taken.

## Coverage reading

Coverage was taken with `cargo fuzz coverage` over each corpus (`llvm-cov`, the `crates/` files that have at least 10 covered lines). The percentage is of the lines in those files, which include code the target does not aim at, so it is a floor.

- Deep structure is reached by `pooled_hashes` (83 percent), `rpc_params` (75 percent), `snap_messages` (56 percent), `consensus_cert` (44 percent) and `net_chain` (44 percent).
- Shallow: `keystore_decrypt` reaches 16 of 230 lines of `local_keystore.rs` because a random file fails the MAC check; a structured keystore generator would go deeper. `bootstrap_pins` (10 percent of `manifest.rs`), `engine_payload` (35 of 942 lines of `engine.rs`) and `net_status` / `net_bft` in `rlpx.rs` and `discv4.rs` are the next targets to deepen.
- `consensus_header` and `txpool_add` run at 300 to 1,000 executions per second (a state and a signature per input), against millions for the decoders. They need a longer run, not a different design.

## Not done

- `cargo fuzz cmin` (corpus minimisation) was not run; the corpus is 50 MB.
- Long runs of several hours per target: the user-set bound was a few hours in total.
- Stateful and differential targets against geth-XDC (the fork is private and not reachable from here).
