<h1 align="center">xOneRS</h1>

<p align="center">
  <strong>An independent Rust execution client for XDC Network and Ethereum.</strong>
  <br />
  Pre-1.0. Apothem follow and RPC are supported. XDC mainnet is not qualified yet. Ethereum networks are experimental.
  <br />
  <a href="https://xone.sh">xone.sh</a> &middot;
  <a href="https://xone.sh/docs/">Docs</a> &middot;
  <a href="https://xone.sh/browser-node/">Browser Node Lab</a> &middot;
  <a href="https://github.com/xOneSH/xone-rs/releases/latest">Latest release</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License: AGPL-3.0-or-later" /></a>
  <a href="https://github.com/xOneSH/xone-rs/releases/latest"><img src="https://img.shields.io/github/v/release/xOneSH/xone-rs?label=release" alt="Latest release" /></a>
  <a href="https://hub.docker.com/r/xonesh/xone/tags"><img src="https://img.shields.io/badge/docker-xonesh%2Fxone-2496ED.svg?logo=docker&logoColor=white" alt="Docker: xonesh/xone" /></a>
  <a href="https://xone.sh/docs/"><img src="https://img.shields.io/badge/docs-xone.sh-informational.svg" alt="Docs" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &middot;
  <a href="#supported-networks">Networks</a> &middot;
  <a href="#documentation">Docs</a> &middot;
  <a href="#status">Status</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

xOneRS (binary `xone`) is an independent Rust implementation of the XDC protocol (XDPoS V1 and V2). It is not a fork of the Go XDC client, and it also runs Ethereum rules. This repository is the public source of xOneRS; releases are cut from it and tagged here.

## Contents

- [Highlights](#highlights)
- [Quick start](#quick-start)
- [Supported networks](#supported-networks)
- [Documentation](#documentation)
- [Conformance](#conformance)
- [Status](#status)
- [Community and contact](#community-and-contact)
- [Contributing and security](#contributing-and-security)
- [License](#license)

## Highlights

- **XDC, independently.** XDPoS V1 and V2, XDC system transactions and the XDCx precompiles, so XDC has a second implementation besides the Go client.
- **Ethereum rules too.** Engine API V1 to V5 under `--chain mainnet|sepolia|hoodi`, which is experimental. Hive and EEST suites run against it.
- **evm2 engine.** evm2 is the default execution engine on every network; revm stays available with `--exec.backend revm` on the same datadir. Both engines run the same state, and a transaction evm2 refuses runs on revm ([execution engine](docs/ops/exec-backend.md)).
- **Modular crates.** Consensus, EVM, state, sync, networking and RPC are separate libraries with a checked dependency direction (`ci/check-layering.sh`).
- **Familiar operations.** Flags, environment variables and RPC namespaces follow the Go XDC client where the behaviour matches, including `GETH_*` fallbacks.
- **Post-quantum devnet.** The `-pq` release binary runs XDC QNet (chain 5051), a hybrid post-quantum XDPoS devnet, and carries the `xone pq` tools ([post-quantum research](docs/pq/README.md)).
- **Release artifacts.** Each release publishes `SHA256SUMS` and an SBOM. A signed release also has `SHA256SUMS.minisig`; a release without it is unsigned. v0.2.21 has no `SHA256SUMS.minisig`, so check its files against the SHA-256 table in the [release notes](https://github.com/xOneSH/xone-rs/releases/tag/v0.2.21). Keys and verification: [release](docs/ops/release.md).

## Quick start

The latest release is [v0.2.21](https://github.com/xOneSH/xone-rs/releases/tag/v0.2.21) (linux/amd64 only).

### Download a release

| File | Download |
|---|---|
| Static tarball | [xone-0.2.21-linux-x86_64-musl.tar.gz](https://dl.xone.sh/xone/v0.2.21/xone-0.2.21-linux-x86_64-musl.tar.gz) or [GitHub release](https://github.com/xOneSH/xone-rs/releases/download/v0.2.21/xone-0.2.21-linux-x86_64-musl.tar.gz) |
| Debian package | [xone_0.2.21_amd64.deb](https://dl.xone.sh/xone/v0.2.21/xone_0.2.21_amd64.deb) |
| Raw binary | [xone-rs-v0.2.21-linux-amd64](https://dl.xone.sh/xone/v0.2.21/xone-rs-v0.2.21-linux-amd64) |
| Raw binary with PQ devnet features (QNet 5051) | [xone-rs-v0.2.21-linux-amd64-pq](https://dl.xone.sh/xone/v0.2.21/xone-rs-v0.2.21-linux-amd64-pq) |
| Checksums and SBOM | [SHA256SUMS](https://dl.xone.sh/xone/v0.2.21/SHA256SUMS), [xone-0.2.21.cdx.json](https://dl.xone.sh/xone/v0.2.21/xone-0.2.21.cdx.json) |
| Latest-release manifest | [dl.xone.sh/xone/latest.json](https://dl.xone.sh/xone/latest.json) |

```sh
curl -fLO https://dl.xone.sh/xone/v0.2.21/xone-0.2.21-linux-x86_64-musl.tar.gz
curl -fLO https://dl.xone.sh/xone/v0.2.21/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf xone-0.2.21-linux-x86_64-musl.tar.gz
./xone-0.2.21-linux-x86_64-musl/xone --version
./xone-0.2.21-linux-x86_64-musl/xone --network apothem --datadir ./apothem-data --http
```

JSON-RPC answers on `127.0.0.1:8545`. For systemd from a verified tarball, see [ops/install.md](ops/install.md).

### xone.sh installer

```sh
curl -fsSL https://xone.sh | bash -s -- apothem
```

The installer sets up a managed node and takes `status`, `logs`, `update` or `stop` when run again. It installs its own pinned, sha256-checked release, which can be older than the latest release. For v0.2.21 today, use the direct download or the Docker image above.

### Docker

```sh
docker pull docker.io/xonesh/xone:0.2.21
docker run --rm docker.io/xonesh/xone:0.2.21 --version
docker run -d --name xone-apothem \
  -v xone-apothem:/data -p 127.0.0.1:8545:8545 -p 30303:30303 -p 30303:30303/udp \
  docker.io/xonesh/xone:0.2.21 --network apothem --datadir /data --http --http.addr 0.0.0.0
```

Tags `0.2.21`, `v0.2.21` and `latest` point at the same linux/amd64 image. `latest` moves with each release, so pin a validator's image by digest. The image runs as uid 10001 and keeps its data in `/data`. The [Dockerfile](Dockerfile) wraps the release tarball, and the Compose file is [ops/compose/follower.yml](ops/compose/follower.yml).

### Try in the browser

The [Browser Node Lab](https://xone.sh/browser-node/) boots a local xOneRS dev chain in the browser tab, or follows a live network, with no install.

### Build from source

The Rust toolchain is pinned in `rust-toolchain.toml`. Linux x86_64 and aarch64 are the documented build hosts, with notes for [macOS](docs/ops/macos-arm64.md), [Nix](docs/ops/nix.md) and [WSL2](docs/ops/wsl2.md).

```sh
git clone https://github.com/xOneSH/xone-rs.git && cd xone-rs
ops/check-build-deps.sh
cargo build --locked --release -p xone
./target/release/xone --network apothem --datadir ./apothem-data --http
```

`eth_chainId` returns `0x33` on Apothem. For a local chain with a funded developer account, run `./target/release/xone --dev`. Next steps: the [first-node guide](docs/ops/first-node.md) and [troubleshooting](docs/ops/troubleshooting.md).

## Supported networks

| Network | Chain id | Flag | State |
|---|---|---|---|
| XDC Apothem testnet | 51 | `--network apothem` | Follow and RPC supported. Producing blocks is not open yet |
| XDC mainnet | 50 | `--network mainnet` | Not qualified. `--mine` needs `--mine.mainnet` |
| Private XDC devnets | any | `xone network init`, `--dev` | Follow, snapshot, archive and producing blocks all work ([devnet](docs/ops/devnet.md)) |
| XDC QNet (hybrid PQ devnet) | 5051 | `--network qnet` | Needs the `-pq` binary; full sync only ([QNet run record](docs/ops/qnet-run-record.md)) |
| Ethereum mainnet, Sepolia, Hoodi | 1, 11155111, 560048 | `--chain` | Experimental, driven by a consensus client ([ethereum](docs/ops/ethereum.md)) |
| net2040 | 2040 | `--net2040` | Retired on 1 Dec 2026. Past runs only |

The [support matrix](docs/ops/support-matrix.md) is generated from `docs/ops/capabilities.json` and links the evidence for each cell.

## Documentation

| Topic | Where |
|---|---|
| Documentation index | [docs/README.md](docs/README.md) |
| Operator book (install, run, operate) | [docs/operator](docs/operator/README.md) and [xone.sh/docs](https://xone.sh/docs/) |
| CLI flags | [docs/cli/flags.md](docs/cli/flags.md) |
| JSON-RPC and GraphQL | [docs/rpc](docs/rpc/README.md) |
| Post-quantum research | [docs/pq](docs/pq/README.md) |
| TLS for RPC | [docs/ops/rpc-tls.md](docs/ops/rpc-tls.md) |
| Keys and remote signing | [keys](docs/ops/keys.md) and [remote signer](docs/ops/remote-signer.md) |
| Execution engine (evm2 and revm) | [docs/ops/exec-backend.md](docs/ops/exec-backend.md) |
| Monitoring | [docs/ops/monitoring.md](docs/ops/monitoring.md) |
| Migrating from the Go XDC client | [docs/ops/migrate-from-geth-xdc.md](docs/ops/migrate-from-geth-xdc.md) |
| Architecture decisions | [docs/adr](docs/adr) |
| Release notes | [CHANGELOG.md](CHANGELOG.md) and [GitHub releases](https://github.com/xOneSH/xone-rs/releases) |

## Conformance

xOneRS publishes no sync-time, disk or throughput claim for any public network.

**Measured conformance.** Hive and official Ethereum state-test results below are recorded counts, not estimates.

**Conformance results** (Ethereum-rules mode, not mainnet, not a chain follow). Hive checkout `9a8517a3`. Each row names the build and the date. Raw files for the v0.2.9 rows: [conformance/hive/results/v0.2.9 at v0.2.10](https://github.com/xOneSH/xone-rs/tree/v0.2.10/conformance/hive/results/v0.2.9). Misses are listed.

| Suite | xOneRS build | Result | Misses | Date |
|---|---|---|---|---|
| Hive `rpc-compat` | v0.2.9 release | 325/325 | none | 28 Nov 2026 |
| Hive `graphql` | v0.2.9 release | **48/52** | `04_eth_estimateGas_contractDeploy`, `05_eth_estimateGas_noParams` (estimateGas search; fixed on `main` after v0.2.9). `35_graphql_pending`, `38_eth_sendRawTransaction_transferEther`: attributed to the Hive fixtures (ethereum/hive#1683, open) and still counted as misses | 28 Nov 2026 |
| Hive `engine` (`engine-api`) | v0.2.9 release | **4 of 5 runs 119/119; 1 run 118/119** | `Invalid NewPayload, Timestamp, Syncing=True, EmptyTxs=False, DynFeeTxs=False (Paris)` (engine-sync race, fixed on `main` after v0.2.9). An earlier build (v0.2.8, 28 Nov) scored 117/119: `Invalid Missing Ancestor ReOrg, StateRoot` P9 and P10 | 28 Nov 2026 |
| Hive `devp2p` | not listed | A current devp2p result is not published yet. No older count is quoted without its raw file. | (the discv5 and eth cases that miss are in the unpublished run) | |
| EEST state tests (`--state.eth`, tests@v21.0.3) | v0.2.9 release | Amsterdam 16,907/16,907; Osaka 14,664/14,664; Prague 13,919/13,919; Cancun 11,569/11,569 | none | 28 Nov 2026 |
| EEST offline gate (tests@v21.0.3) | `main` of 4 Dec 2026 plus two error-text mappings, not a release | state 83,559/83,559; blockchain 104,901/104,901; transaction 750/750 | the first run on unmodified `main` failed 11 blockchain cases (error text did not map to the EEST name); fixed | 4 Dec 2026, see `conformance/statetest/RUNS.md` |
| EEST state tests (tests@v21.0.2) | `main` build of 16 Nov | Cancun 11,568; Prague 13,919; Osaka 14,665; Amsterdam 16,908, all passed | one Cancun case skipped, never counted as a pass (fixture omits `env.blockHashes`) | 16 Nov 2026 |

Newer builds have newer runs that are not published yet. This table is only what a reader can open today.

What this is not:

- No mainnet performance claim, for Ethereum or XDC. Hive and EEST results are not mainnet qualification. XDC mainnet follow and block production are not qualified.
- No cross-client comparison appears in this README.
- No results from the Apothem follow are published yet.

## Status

xOneRS is pre-1.0 and under active development.

- **Ready to try:** following Apothem, RPC, and private devnets with snapshots and archive mode.
- **Not qualified:** XDC mainnet follow or block production, a 72-hour producer soak, and full-history replay on real disk ([replay records](conformance/harness/RUNS.md)).
- **Experimental:** Ethereum networks. No released build has followed one to the head from genesis.

Post-quantum work is a separate research stream in `docs/pq/`, live on the QNet devnet. It does not establish quantum resistance for the current XDC protocol or authorize a network change.

## Community and contact

- Website: [xone.sh](https://xone.sh)
- X: [@xone_sh](https://x.com/xone_sh)
- Email: [hello@xone.sh](mailto:hello@xone.sh)

## Contributing and security

- Read [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests go against `main`, and outside contributions need the [CLA](CLA.md).
- Don't file a public issue for a vulnerability. [SECURITY.md](SECURITY.md) has the report channel and response times.

## License

Copyright 2026 xOneSH. Released versions of xOneRS are licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later). xOneSH also offers a **commercial license**, for embedding xOneRS in a closed product or running a modified node as a service without publishing the changes. Email hello@xone.sh. [LICENSING.md](LICENSING.md) explains which one you need, and [NOTICE](NOTICE) lists attributions. Versions released under GPL-3.0-or-later keep those rights.

[`crates/xone-xdcx-precompiles`](crates/xone-xdcx-precompiles/NOTICE) (the XDCx ring-signature and bulletproof precompiles at 0x1e and 0x28, ported from XDPoSChain) is **LGPL-3.0-or-later** and is not part of the dual license. XDC needs it to validate its history, so the default build links it. `RUSTFLAGS="--cfg xone_no_xdcx_privacy"` leaves it out.

## Acknowledgements

[XDPoSChain](https://github.com/XinFinOrg/XDPoSChain), [go-ethereum](https://github.com/ethereum/go-ethereum), [revm](https://github.com/bluealloy/revm), [Alloy](https://github.com/alloy-rs/alloy) and [rustls](https://github.com/rustls/rustls). xOneRS is built on their work.
