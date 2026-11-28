# Disposable xone process for integration tests (#715)

`bin/xone/tests/fixture/mod.rs` starts the real `xone --dev` binary for a test:

```rust
mod fixture;
let node = fixture::DevNode::start("my-test", &[]).unwrap();
assert_eq!(node.rpc("eth_chainId", "[]"), serde_json::json!("0x539"));
// node.http, node.ws, node.datadir, node.chain_id
```

* Every port is `:0` and read back from `--dev.connection-file`, and each node has its own
  datadir under the temp dir, so tests can run in parallel.
* `start` waits at most 30 s. If the child exits or does not serve in time, the error holds the
  last 4 KiB of its log.
* Dropping the value (also on a test panic) kills and reaps the child and removes its directory.
  A test process killed with SIGKILL cannot run `Drop`; that child then outlives it.

It is separate from the in-process `NodeBuilder` tests. `bin/xone/tests/fixture_dev_node.rs`
tests the fixture itself (parallel isolation, startup error log, no process left after drop).
