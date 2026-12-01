# Ephemery (weekly-reset testnet)

Ephemery resets on a fixed period. Each iteration has its own genesis: chain id `39438000 + iteration`, a new genesis time and a new validator set.

The node does not fetch anything. Start it with the released files from `ephemery-testnet/ephemery-genesis`:

```
xone --chain ephemery --override.genesis genesis.json --bootnodes <enodes from el-bootnodes.txt>
```

- `--chain ephemery` without `--override.genesis` is refused.
- At start the node checks the genesis against the clock (`xone_chainspec::ephemery::check_genesis`). It refuses a genesis from another iteration and an expired one, and prints one error.
- No bootnodes are built in. Pass `--bootnodes` from the release.
- No automatic reset. At each reset the operator stops the node, wipes the datadir, downloads the new genesis and bootnodes, and starts again.
- `--chain ephemery` is a command-line flag. It is not read from a config file.

The anchor constants in `crates/xone-chainspec/src/ephemery.rs` come from `values.env`. Bump them if the period changes.
