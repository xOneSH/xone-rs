# blocktest vectors (issue #230)

Pinned `xone evm blocktest` fixtures in this client's XDC header encoding. `genesis-only.json` has no blocks; `empty-block.json` applies one empty block on top of the same genesis. Forks after ConstantinopleFix are skipped by the runner.

`recreate.json` is EEST tests@v21.0.2 `test_recreate` at ConstantinopleFix (#1965), in Ethereum header RLP (`--state.eth`): a contract self-destructs and is recreated by CREATE2; the recreated account must start with no storage in the post state that the next block runs on.
