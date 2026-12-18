# xOneRS

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust 1.94.0](https://img.shields.io/badge/rust-1.94.0-orange.svg)](rust-toolchain.toml)

**A Rust execution client for the XDC Network.**

xOneRS is the Rust client of the xOne family (xOneRS, xOneTS, xOneC, xOnePy). It is an independent implementation of the XDC protocol (XDPoS V1 and V2), not a fork of [geth-XDC](https://github.com/XinFinOrg/XDPoSChain). The node binary is `xone`; library crates keep the `xone-*` names.

**[Quick start](#quick-start)**
| [Docs](docs/README.md)
| [Flags](docs/cli/flags.md)
| [JSON-RPC](docs/rpc/README.md)
| [Support matrix](docs/ops/support-matrix.md)
| [Contributing](CONTRIBUTING.md)

## Why xOneRS

- **Client diversity.** A second, independent XDC implementation, written from scratch in Rust, so a bug in the go-ethereum-based client is not the only path the network has.
- **Modular crates.** Consensus, EVM, state, sync, networking and RPC are separate libraries with an enforced dependency direction. The same crates can be tested and reused without running a full node.
- **Familiar operations.** Flags, environment variables and RPC namespaces follow geth-XDC where the behaviour matches, including `GETH_*` fallbacks when `XONE_*` is unset.
- **Measured conformance.** Hive and official Ethereum state-test results below are recorded counts, not estimates. No sync-time or hardware benchmark is published yet.

## Status

This section describes `main`. A cell is `working` only when the linked guide records a run. The [support matrix](docs/ops/support-matrix.md) is generated from `docs/ops/capabilities.json`.

| Area | What runs on `main` | Guide |
| --- | --- | --- |
| Follow net2040 (chain 2040) | Full sync from genesis on its own MDBX state; roots, receipts, gas and bloom checked per block; restart resumes | [net2040-follow](docs/ops/net2040-follow.md) |
| Follow Apothem (chain 51) | Full sync from genesis; built-in bootnodes, or `ops/bootnodes/apothem.txt` | [apothem-follow](docs/ops/apothem-follow.md) |
| Sync modes | `--syncmode full` (default), `snap` and `fast` (same mode) from any snap/1 peer, geth-XDC included; `light` follows verified headers and serves a bounded RPC view; `--gcmode archive` keeps the state of every block (empty datadir, full sync only) | [sync modes](docs/ops/net2040-sync-modes.md), [light](docs/ops/light.md), [archive](docs/ops/archive.md) |
| Snapshots, minimal node | `xone snapshot export` and `import`; `--minimal` keeps only what consensus reads | [snapshot](docs/ops/snapshot.md) |
| Disk state | `--state.disk` keeps the head state on disk instead of in memory | [disk-state](docs/ops/disk-state.md) |
| Producer (`--mine`) | Runs on private devnets (V1 into V2, kill -9 safe) and is allowed on Apothem; refused on mainnet (chain 50). A mint on a public network needs the owner's approval | [first-mint-local](docs/ops/first-mint-local.md), [keys](docs/ops/keys.md) |
| JSON-RPC, GraphQL | HTTP, WebSocket and IPC; `--graphql` serves EIP-1767 at `/graphql` | [JSON-RPC](docs/rpc/README.md) |
| Private-loopback follow | A follower of a private geth-XDC chain | [first-follow](docs/ops/first-follow.md) |
| Release and operations | Local release script; systemd and Docker install from a signed tarball | [release](docs/ops/release.md), [install](ops/install.md) |

**Not qualified:** a mainnet (chain 50) follow or mint, a 72 h producer soak, and full-history replay on real disk. `--mine` is refused on chain 50. Replay records are in [conformance/harness/RUNS.md](conformance/harness/RUNS.md).

Published v0.2.9 binaries, with `SHA256SUMS`, are at [dl.xone.sh](https://dl.xone.sh/xone/v0.2.9/xone-rs-v0.2.9-linux-amd64). This repository has no public release tags yet. Prefer building from `main`.

## Compared with other clients

xOneRS is for XDC. [reth](https://github.com/paradigmxyz/reth) and [Erigon](https://github.com/erigontech/erigon) are Ethereum execution clients. The similarity is architectural: xOneRS, like reth, is a modular Rust node built as libraries; like Erigon it stores chain data in MDBX. That is not a performance claim — no sync-time, disk-size or RPC-throughput comparison with reth, Erigon or geth-XDC has been published.

Ethereum-rules mode exists so official [Hive](https://github.com/ethereum/hive) suites and [EEST](https://github.com/ethereum/execution-spec-tests) fixtures can run. A short Ethereum `extraData` in a genesis file selects Ethereum fork order for that datadir. XDC networks keep XDC rules and genesis hashes.

### xOneRS and geth-XDC

geth-XDC ([XinFinOrg/XDPoSChain](https://github.com/XinFinOrg/XDPoSChain)) is the production Go client. The table states only facts that can be checked in this repository or in a recorded run.

| | xOneRS | geth-XDC (XDPoSChain) |
| --- | --- | --- |
| Language | Rust (toolchain pinned to 1.94.0) | Go (go-ethereum fork) |
| Lineage | Independent implementation | Downstream of go-ethereum |
| Consensus | XDPoS V1 and V2 | XDPoS V1 and V2 |
| Storage | MDBX | LevelDB (`syndtr/goleveldb` in that module) |
| CLI | geth-style flags; `XONE_*`, with `GETH_*` fallback | geth flags |
| JSON-RPC | `eth`, `xdc`, `net`, `web3`, `txpool`, `admin`, `perm`, `debug`, `xdpos`, `ots`, `trace` on HTTP, WS and IPC | geth JSON-RPC plus XDC extensions |
| GraphQL | EIP-1767 at `/graphql` (`--graphql`) | geth GraphQL |
| Hive `rpc-compat` | **325/325** on the 28 Nov 2026 `main` build, Hive `9a8517a3`, 28 Nov 2026 (was 273/273 at the 16 Nov 2026 `main` build on an older Hive) | not recorded here |
| Hive `devp2p` | **60/62** on the 16 Nov 2026 `main` build: discv4 16/16, discv5 9/11, eth 25/25, snap 6/6, snap2 4/4. The discv5 losses are host-side: the Docker bridge translates the packet source address, so `PingMultiIP` fails, as it does on geth in the same setup | discv5 9/11 in the same comparison run |
| Hive `graphql` | **50/52** on the 28 Nov 2026 `main` build, Hive `9a8517a3`, 28 Nov 2026, `--sim.parallelism 2`, after the GraphQL `estimateGas` fix (48/52 before that fix; 46/52 at the 16 Nov 2026 GraphQL fix build). Cases 35 and 38 are expected failures; geth fails both | **40/52** at the 16 Nov 2026 GraphQL fix build |
| EEST state tests | Under `xone evm statetest --state.eth`: Cancun **11,568**, Prague **13,919**, Osaka **14,665**, Amsterdam **16,908**, all passed ([RUNS.md](conformance/statetest/RUNS.md)). One Cancun case is skipped, never passed: the fixture omits the block-0 hash | not recorded here |
| Mainnet (chain 50) | Not qualified; `--mine` refused | Production client |
| Apothem (chain 51) | Follow and RPC qualified on `main` | Production testnet client |
| License | [AGPL-3.0-or-later](LICENSE) (open source), or a commercial license from xOneSH | LGPL-3.0 / GPL-3.0 (`COPYING.LESSER` and `COPYING`, same split as go-ethereum) |

Current `main` includes the Hive commits above.

## Architecture

Crate dependencies point downward only. `ci/check-layering.sh` enforces the ranks.

```mermaid
flowchart TB
  subgraph types ["Types and rules"]
    primitives["xone-primitives"]
    chainspec["xone-chainspec"]
  end
  subgraph execution ["Execution and state"]
    evm["xone-evm"]
    state["xone-state"]
    executor["xone-executor"]
  end
  subgraph consensus ["Consensus and signing"]
    signer["xone-signer"]
    xdpos["xone-consensus"]
  end
  subgraph storage ["Storage"]
    db["xone-db"]
    snap["xone-snap"]
  end
  subgraph network ["Network and sync"]
    net["xone-net"]
    sync["xone-sync"]
  end
  subgraph node ["Node"]
    builder["xone-builder"]
    rpc["xone-rpc"]
    xnode["xone-node"]
    bin["xone binary"]
  end
  primitives --> chainspec
  primitives --> evm
  primitives --> state
  primitives --> signer
  chainspec --> executor
  evm --> executor
  state --> executor
  signer --> xdpos
  chainspec --> xdpos
  executor --> db
  db --> net
  db --> sync
  snap --> sync
  net --> xnode
  sync --> xnode
  builder --> xnode
  rpc --> xnode
  xnode --> bin
```

The binary lives in `bin/xone`. A second binary, `xone-enrtree` (from `xone-net`), builds and signs an EIP-1459 DNS tree. Rule specs are in `spec/`, decisions in `docs/adr/`, flags in [docs/cli/flags.md](docs/cli/flags.md), JSON-RPC methods in [docs/rpc](docs/rpc/README.md).

## Quick start

New here? Start at the [first-node guide](docs/ops/first-node.md). On a clean build host, `ops/check-build-deps.sh` lists missing native prerequisites (C compiler and make for libmdbx, clang and libclang for bindgen, git, python3, rustup) and changes nothing unless you pass `--install`.

### Build from source

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.94.0). Linux x86_64 and aarch64 are the documented build hosts. On Windows, run the Linux binary inside WSL2 with the datadir on the Linux filesystem ([WSL2](docs/ops/wsl2.md)). macOS and Nix notes: [macos-arm64](docs/ops/macos-arm64.md), [nix](docs/ops/nix.md).

```sh
git clone https://github.com/xOneSH/xone-rs.git
cd xone-rs
ops/check-build-deps.sh
cargo build --locked --release -p xone
./target/release/xone --version
```

Or, in the Nix development shell: `nix develop -c cargo build --locked -p xone`.

### Follow Apothem

```sh
./target/release/xone doctor
./target/release/xone --network apothem --datadir ./apothem-data checkconfig
./target/release/xone --network apothem --datadir ./apothem-data --http
```

The node uses the built-in Apothem bootnodes when `--bootnodes` is omitted (every XDC network's list starts with its `seed.xdc.dev` nodes), imports every block on its own state, and serves JSON-RPC on `127.0.0.1:8545` (APIs `eth,net,web3`). To pin the bootnode list yourself: `--bootnodes "$(grep ^enode ops/bootnodes/apothem.txt | paste -sd,)"`. The [Apothem guide](docs/ops/apothem-follow.md) covers ports, metrics and the SkyNet report. For net2040 use [net2040-follow](docs/ops/net2040-follow.md).

In another terminal:

```sh
./target/release/xone wait-ready --network apothem --timeout 600
./target/release/xone sync-status --rpc http://127.0.0.1:8545 --count 3
curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' 127.0.0.1:8545
# Apothem returns "0x33"
```

Stop with Ctrl-C or SIGTERM; the next start resumes at the same head. Hardware sizing and sync duration are not published; time and disk depend on the machine and the sync mode.

### Local dev chain

```sh
./target/release/xone --dev
```

`--dev` starts an isolated chain (id 1337) with one in-memory validator, a funded developer account, and implied `--mine`, `--http` and `--nodiscover`. It is refused together with a network flag, `--keystore` or `--password`. See the `--dev` row in [flags](docs/cli/flags.md).

## Install, Docker and configuration

Operator book (install, run, Ethereum, operations, CLI and JSON-RPC): [`docs/operator`](docs/operator/README.md), built with `mdbook build docs/operator`. The operator guides on the website are at https://xone.sh/docs/.

- **Verified release tarball and systemd:** [ops/install.md](ops/install.md). The [Dockerfile](Dockerfile) wraps that same signed musl tarball (`make release && make docker`) as `xone:<version>`. It does not compile from source, and there is no `latest` tag on purpose.
- **Compose (after the image exists):** [ops/compose/follower.yml](ops/compose/follower.yml).
- **Config file:** flags override the file; the file overrides defaults. Environment variables are `XONE_<NAME>` (for example `--http.api` is `XONE_HTTP_API`).

```sh
./target/release/xone --network apothem dumpconfig
./target/release/xone --config ./xone.toml checkconfig
```

`xone --help` lists flags; `xone completions <bash|zsh|fish>` and `xone manpage` emit shell completions and a man page. Other useful commands: `xone genesis-hash --network apothem`, `xone attach`, `xone rpc check`, `xone evm statetest`, `xone evm t8n`, `xone snapshot export` / `import`.

### JSON-RPC, GraphQL and authenticated RPC

HTTP and WebSocket are off until enabled. IPC is on by default at `<datadir>/xone.ipc`. Default HTTP/WS APIs are `eth,net,web3`. Do not bind HTTP or WS to a public address without understanding the risk; `admin`, `debug`, `trace`, `ots` and `perm` are never on public HTTP unless listed.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--http` | off | Enable HTTP JSON-RPC |
| `--http.addr` / `--http.port` | `localhost` / `8545` | HTTP listen address |
| `--http.api` | `eth,net,web3` | Namespaces on HTTP |
| `--ws` | off | Enable WebSocket JSON-RPC |
| `--ws.addr` / `--ws.port` | `localhost` / `8546` | WebSocket listen address |
| `--graphql` | off | EIP-1767 GraphQL at `/graphql` on the HTTP listener (implies `--http`) |
| `--authrpc.addr` / `--authrpc.port` | `localhost` / `8551` | Authenticated RPC (JWT via `--authrpc.jwtsecret`) |
| `--metrics` | off | Metrics on `127.0.0.1:6060` |
| `--port` / `--discovery.port` | `30303` | P2P TCP and UDP |

Authenticated RPC (`--authrpc`, JWT via `--authrpc.jwtsecret`) serves the Engine API on the `engine` namespace: `engine_newPayloadV1`–`V5`, `engine_forkchoiceUpdatedV1`–`V4`, `engine_getPayloadV1`–`V5`, payload-body and blob methods, and `engine_exchangeCapabilities`. `engine_newPayloadV6`, `engine_forkchoiceUpdatedV5` and `engine_getPayloadV6` are offered when Bogota is scheduled. These methods execute only under Ethereum rules (`--chain mainnet|sepolia|hoodi` and Ethereum Hive/EEST fixtures); on XDC networks `engine_newPayload*` answers method not found. Pairing with a consensus client is documented in [docs/ops/ethereum.md](docs/ops/ethereum.md). That path is experimental: no released build has followed an Ethereum network to the head from genesis, and it is not for validators yet.

Namespaces and method lists: [docs/rpc](docs/rpc/README.md).

## Conformance

Counts below are from recorded runs, not reconstructions. EEST tables live in [conformance/statetest/RUNS.md](conformance/statetest/RUNS.md). The Hive adapter is [conformance/hive](conformance/hive/README.md).

| Suite | Result | Commit |
| --- | --- | --- |
| Hive `ethereum/rpc-compat` | 325/325 (Hive `9a8517a3`, 28 Nov 2026) | the 28 Nov 2026 `main` build |
| Hive `devp2p` | 60/62 (discv4 16/16, discv5 9/11, eth 25/25, snap 6/6, snap2 4/4) on the 16 Nov 2026 `main` build; at Hive `9a8517a3` on 18 Dec 2026, xoners v0.2.13 passed discv4 16/16 and discv5 11/11 on the CI runner | the 16 Nov 2026 `main` build. `PingMultiIP` fails only where the Docker bridge translates the packet source address, and geth fails it there too |
| Hive `ethereum/graphql` | 50/52 (Hive `9a8517a3`, 28 Nov 2026, `--sim.parallelism 2`, after the GraphQL `estimateGas` fix; cases 35 and 38 are expected failures, geth 40/52 at the 16 Nov 2026 GraphQL fix build) | the 28 Nov 2026 `main` build |
| Hive `ethereum/engine` (`engine-api`) | 119/119 (Hive `9a8517a3`, 28 Nov 2026, `--sim.parallelism 2`). The earlier 117/119 failures, `Invalid Missing Ancestor ReOrg, StateRoot` P9 and P10, came from a disk guard `df` child that timed out on a loaded host and stopped block import; fixed in the statvfs disk guard change. | [conformance/hive](conformance/hive/README.md) |
| EEST `state_tests` `--state.eth` | Cancun 11,568/11,568, Prague 13,919/13,919, Osaka 14,665/14,665, Amsterdam 16,908/16,908 | [RUNS.md](conformance/statetest/RUNS.md) (after the EIP-8037 transaction caps change) |

One Cancun state-test is skipped (never counted as a pass): `blockhash_zero_in_window_control.json` omits `env.blockHashes`, so the executor does not invent the hash of block 0.

The oracle pin for the XDC fork table is in `conformance/PIN`. `crates/xone-chainspec/generated/forks.json` is generated from that geth-XDC source. Regeneration needs read access to the private oracle repository (`conformance/fetch-geth.sh`).

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests go against `main`. The usual local gate is `cargo fmt --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, and `cargo test --locked --workspace`.

- [First node](docs/ops/first-node.md) and [troubleshooting](docs/ops/troubleshooting.md)
- [Documentation index](docs/README.md)
- [Architecture review](docs/reviews/2026-11-10-architecture-scale-pq-review.md)

Post-quantum work is a separate research stream in `docs/pq/`. It does not establish quantum resistance for the current XDC protocol or authorize a network change.

## Security

Do not file a public issue for a vulnerability: see [SECURITY.md](SECURITY.md) for the report channel, supported versions and response times. Operator checking of signed client advisories is documented in [docs/ops/advisories.md](docs/ops/advisories.md).

## License

xOneRS is copyright 2026 xOneSH and open source under the [GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later). xOneSH also sells a commercial license.

- **Free under the AGPL:** use, study, modify and redistribute xOneRS for any purpose, including running your own nodes, validators and masternodes in production. If you distribute a modified version, or let users interact with a modified version over a network, you must offer them its source under the AGPL.
- **Commercial license:** for companies that want to keep their changes private, embed xOneRS in a closed product, or run a modified node as a hosted service without publishing the changes. Contact hello@xone.sh. [LICENSING.md](LICENSING.md) explains when you need one.
- **Earlier releases:** versions released under GPL-3.0-or-later keep those GPL rights.

See [LICENSE](LICENSE) for the binding terms, [LICENSING.md](LICENSING.md) for a plain-language guide, and [NOTICE](NOTICE) for attributions. Contributions need the [Contributor License Agreement](CLA.md).

**Separately licensed component:** [`crates/xone-xdcx-precompiles`](crates/xone-xdcx-precompiles/NOTICE) (the XDCx ring-signature and bulletproof precompiles at 0x1e and 0x28, ported from XDPoSChain) is **LGPL-3.0-or-later** and is not part of the dual license. XDC chains need it to validate their history (XDC mainnet from block 4 to 80,369,999), so the default build links it. `RUSTFLAGS="--cfg xone_no_xdcx_privacy" cargo build -p xone` leaves it out; that build can't validate XDC blocks that call those precompiles, and stops with a fatal error if it meets one.

## Acknowledgements

xOneRS is an independent implementation, but it would be slower and weaker without the work it is measured against:

- [XDPoSChain / geth-XDC](https://github.com/XinFinOrg/XDPoSChain) — the production XDC client, the fork-table oracle, and the behaviour xOneRS has to match on XDC networks.
- [go-ethereum](https://github.com/ethereum/go-ethereum) — CLI shape, RPC namespaces and the Hive suites used above.
- [reth](https://github.com/paradigmxyz/reth) and [Erigon](https://github.com/erigontech/erigon) — modular Rust client design and the MDBX storage tradition.
- [revm](https://github.com/bluealloy/revm) and [Alloy](https://github.com/alloy-rs/alloy) — the EVM and primitive crates this node is built on.
