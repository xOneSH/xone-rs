# Raw run outputs

This place held the raw Hive runs of each release (result JSON, client logs, EEST notes). The raw outputs are kept privately and are not part of the public tree;
the results they support are summarised in `conformance/hive/README.md`,
`conformance/statetest/RUNS.md` and `CHANGELOG.md`.

To reproduce them from this tree:

- Hive: build the client with `cargo build --release -p xone`, check out
  https://github.com/ethereum/hive, then run
  `conformance/hive/run.sh <hive-checkout> target/release/xone` (needs Docker and Go) and
  compare the run with the baseline: `python3 conformance/hive/gate.py <hive-checkout>/workspace/logs`.
- EEST: `conformance/eest/fetch.sh` downloads the pinned execution-spec fixtures and checks their
  sha256, then `python3 conformance/eest/ci.py target/release/xone --jobs 8` runs them against
  `conformance/eest/baseline.json`.
- Recorded RPC answers: `python3 conformance/vectors/rpc/build/build.py <network>` records them
  again from an archive node you run; live-class answers such as `admin_peers` are shape-checked
  only by `rpc-parity`.
