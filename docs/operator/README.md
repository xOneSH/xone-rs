# xone operator book

How to install, run and operate xone, the XDC and Ethereum execution client of xOneRS.

- **Getting started**: [first node](ops/first-node.md), then [first follower](ops/first-follow.md).
- **Ethereum** (`--chain mainnet|sepolia|hoodi` with a consensus client): [ethereum](ops/ethereum.md),
  and [moving from geth or reth](ops/migrate-from-geth-reth.md).
- **XDC networks**: [moving from geth-XDC](ops/migrate-from-geth-xdc.md).
- **Operations**: monitoring, snapshots, archive, troubleshooting and the rest of `docs/ops`.
- **Reference**: [node flags](cli/flags.md), [every subcommand](cli/commands.md) and the
  [JSON-RPC methods](rpc/README.md).

The pages are the files under `docs/ops`, `docs/cli` and `docs/rpc` in the repository; this book
only orders them. Build it with `mdbook build docs/operator`.
