# t8n vectors (issue #230)

Each directory is one `evm t8n` run: the inputs (`alloc.json`, `env.json`, `txs.rlp`, `args.json` with
the fork and chain id) and the outputs of the pinned geth-XDC `evm` (`conformance/PIN`, `go build
./cmd/evm`): `exp-result.json` and `exp-alloc.json`. `xone evm t8n` must write the same bytes
(`bin/xone/src/cmd/evm.rs` tests, `bin/xone/tests/cli.rs::evm_t8n_writes_geth_files`).

- `make.py` writes the inputs; the transactions are signed by `cast mktx` with the public test key
  of the test-junk mnemonic (deterministic signatures, chain id 51).
- `record.sh <evm>` writes the outputs (`--state.reward -1`).

| vector | what |
| --- | --- |
| `transfer` | one value transfer |
| `create` | a contract creation (SSTORE in the init code, the runtime returned) |
| `call-log-revert` | a call that writes a slot and emits LOG1, a call that reverts (status 0), a transfer |
