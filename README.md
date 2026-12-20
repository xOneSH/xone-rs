<h1 align="center">xOne</h1>

<p align="center">
  <strong>An independent Rust execution client for XDC and Ethereum.</strong>
  <br />
  Pre-1.0. Follows XDC Apothem and private devnets. Ethereum networks are experimental.
  <br />
  <a href="https://xone.sh">xone.sh</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License: AGPL-3.0-or-later" /></a>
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

xOne is an independent Rust implementation of the XDC protocol (XDPoS V1 and V2). It is not a fork of [geth-XDC](https://github.com/XinFinOrg/XDPoSChain), and it also runs Ethereum rules. The node binary is `xone`. Results below are dated and name the build they came from. We publish no sync-time, disk or throughput claim for any public network, and none for mainnet.

## Contents

- [Highlights](#highlights)
- [Quick start](#quick-start)
- [Supported networks](#supported-networks)
- [Documentation](#documentation)
- [Performance and conformance](#performance-and-conformance)
- [Status](#status)
- [Community and contact](#community-and-contact)
- [Contributing and security](#contributing-and-security)
- [License](#license)

## Highlights

- **XDC, independently.** XDPoS V1 and V2, XDC system transactions and the XDCx precompiles, so XDC has a second implementation besides the Go client.
- **Ethereum rules too.** Engine API V1 to V5 under `--chain mainnet|sepolia|hoodi`, which is experimental. Hive and EEST suites run against it.
- **evm2 engine.** In this source tree, evm2 is the default engine and revm stays available with `--exec.backend revm`. Releases built before that change default to revm. Both engines run the same state, and a transaction evm2 refuses runs on revm ([execution engine](docs/ops/exec-backend.md)).
- **Modular crates.** Consensus, EVM, state, sync, networking and RPC are separate libraries with a checked dependency direction (`ci/check-layering.sh`).
- **geth-style operations.** Flags, environment variables and RPC namespaces follow geth-XDC where the behaviour matches, including `GETH_*` fallbacks.
- **Release artifacts.** Releases publish `SHA256SUMS`, provenance and an SBOM. A signed release also has `SHA256SUMS.minisig`, a minisign signature over `SHA256SUMS`: v0.2.11 to v0.2.13 are signed by release key `0284F88EE0FDBA19`, and v0.2.14 to v0.2.19 were published unsigned. A release without `SHA256SUMS.minisig` is unsigned. Key ids and how to verify: [security policy](SECURITY.md#release-signatures) and [release](docs/ops/release.md).

## Quick start

### Install with the xone.sh installer

```sh
curl -fsSL https://xone.sh | bash -s -- apothem
```

This installs a pinned, sha256-checked release binary and starts an Apothem follower. Run it again with `status`, `logs`, `update` or `stop`. For systemd from a verified tarball, see [ops/install.md](ops/install.md).

### Build from source

The Rust toolchain is pinned in `rust-toolchain.toml`. Linux x86_64 and aarch64 are the documented build hosts, with notes for [macOS](docs/ops/macos-arm64.md), [Nix](docs/ops/nix.md) and [WSL2](docs/ops/wsl2.md).

```sh
git clone https://github.com/xOneSH/xone-rs.git && cd xone-rs
ops/check-build-deps.sh
cargo build --locked --release -p xone
./target/release/xone --network apothem --datadir ./apothem-data --http
```

JSON-RPC answers on `127.0.0.1:8545`, and `eth_chainId` returns `0x33`. For a local chain with a funded developer account, run `./target/release/xone --dev`. Next steps: the [first-node guide](docs/ops/first-node.md) and [troubleshooting](docs/ops/troubleshooting.md).

### Docker

The [Dockerfile](Dockerfile) wraps the release tarball. Published images (`docker.io/xonesh/xone`) carry `<version>`, plus `latest` for a stable release. `latest` moves with each release, so pin a validator's image by digest. The Compose file is [ops/compose/follower.yml](ops/compose/follower.yml).

## Supported networks

| Network | Chain id | Flag | State on `main` |
|---|---|---|---|
| XDC Apothem testnet | 51 | `--network apothem` | Follow and RPC supported. Producing blocks is not open yet |
| XDC mainnet | 50 | `--network mainnet` | Not qualified. `--mine` needs `--mine.mainnet` |
| Private XDC devnets | any | `xone network init`, `--dev` | Follow, snapshot, archive and producing blocks all work ([devnet](docs/ops/devnet.md)) |
| net2040 | 2040 | `--net2040` | Retired on 1 Dec 2026. Past runs only |
| Ethereum mainnet, Sepolia, Hoodi | 1, 11155111, 560048 | `--chain` | Experimental, driven by a consensus client ([ethereum](docs/ops/ethereum.md)) |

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
| Migrating from geth-XDC | [docs/ops/migrate-from-geth-xdc.md](docs/ops/migrate-from-geth-xdc.md) |
| Architecture decisions | [docs/adr](docs/adr) |

## Performance and conformance

xOne publishes no sync-time, disk or throughput claim for any public network.

- **Execution engine:** in this source tree, evm2 is the default; revm stays available with `--exec.backend revm` on the same datadir ([execution engine](docs/ops/exec-backend.md)).
- **Engine parity:** in this source tree, evm2 and revm gave the same state, receipts and roots on every XDC case checked, which is a sample and not a proof.

**Measured conformance.** Hive and official Ethereum state-test results below are recorded counts, not estimates.

**Conformance results** (Ethereum-rules mode, not mainnet, not a chain follow). Hive checkout `9a8517a3`. Each row names the build and the date. Raw files for the v0.2.9 rows: `https://github.com/xOneSH/xone-rs/tree/v0.2.10/conformance/hive/results/v0.2.9`. Misses are listed.

| Suite | xOne build | Result | Misses | Date |
|---|---|---|---|---|
| Hive `rpc-compat` | v0.2.9 release | 325/325 | none | 28 Nov 2026 |
| Hive `graphql` | v0.2.9 release | **48/52** | `04_eth_estimateGas_contractDeploy`, `05_eth_estimateGas_noParams` (estimateGas search; fixed on `main` after v0.2.9). `35_graphql_pending`, `38_eth_sendRawTransaction_transferEther`: we attribute these to the Hive fixtures (ethereum/hive#1683, open) and still count them as misses | 28 Nov 2026 |
| Hive `engine` (`engine-api`) | v0.2.9 release | **4 of 5 runs 119/119; 1 run 118/119** | `Invalid NewPayload, Timestamp, Syncing=True, EmptyTxs=False, DynFeeTxs=False (Paris)` (engine-sync race, fixed on `main` after v0.2.9). An earlier build (v0.2.8, 28 Nov) scored 117/119: `Invalid Missing Ancestor ReOrg, StateRoot` P9 and P10 | 28 Nov 2026 |
| Hive `devp2p` | not listed | A current devp2p result is not published yet. We do not quote an older count without its raw file. | (the discv5 and eth cases that miss are in the unpublished run) | |
| EEST state tests (`--state.eth`, tests@v21.0.3) | v0.2.9 release | Amsterdam 16,907/16,907; Osaka 14,664/14,664; Prague 13,919/13,919; Cancun 11,569/11,569 | none | 28 Nov 2026 |
| EEST offline gate (tests@v21.0.3) | `main` of 4 Dec 2026 plus two error-text mappings, not a release | state 83,559/83,559; blockchain 104,901/104,901; transaction 750/750 | the first run on unmodified `main` failed 11 blockchain cases (error text did not map to the EEST name); fixed | 4 Dec 2026, see `conformance/statetest/RUNS.md` |
| EEST state tests (tests@v21.0.2) | `main` build of 16 Nov | Cancun 11,568; Prague 13,919; Osaka 14,665; Amsterdam 16,908, all passed | one Cancun case skipped, never counted as a pass (fixture omits `env.blockHashes`) | 16 Nov 2026 |

Newer builds have newer runs that are not published yet. This table is only what a stranger can open today. Hive's public listing (hive.ethpandaops.io) has no xOne rows (checked 9 Dec 2026).

What this is not:

- No mainnet performance claim, for Ethereum or XDC. Hive and EEST results are not mainnet qualification. XDC mainnet follow and block production are not qualified.
- No cross-client comparison appears in this README.
- The installer pins its own release; check `xone.sh` for which one.
- No results from the Apothem follow are published yet.

## Status

xOne is pre-1.0 and under active development.

- **Ready to try:** following Apothem, RPC, and private devnets with snapshots and archive mode.
- **Not qualified:** XDC mainnet follow or block production, a 72-hour producer soak, and full-history replay on real disk ([replay records](conformance/harness/RUNS.md)).
- **Experimental:** Ethereum networks. No released build has followed one to the head from genesis.

Post-quantum work is a separate research stream in `docs/pq/`. It does not establish quantum resistance for the current XDC protocol or authorize a network change.

Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Community and contact

- Website: [xone.sh](https://xone.sh)
- X: [@xone_sh](https://x.com/xone_sh)
- Email: [hello@xone.sh](mailto:hello@xone.sh)

## Contributing and security

- Read [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests go against `main`, and outside contributions need the [CLA](CLA.md).
- Don't file a public issue for a vulnerability. [SECURITY.md](SECURITY.md) has the report channel and response times.

## License

Copyright 2026 xOneSH. Released versions of xOne are licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later). xOneSH also offers a **commercial license**, for embedding xOne in a closed product or running a modified node as a service without publishing the changes. Email hello@xone.sh. [LICENSING.md](LICENSING.md) explains which one you need, and [NOTICE](NOTICE) lists attributions. Versions released under GPL-3.0-or-later keep those rights.

[`crates/xone-xdcx-precompiles`](crates/xone-xdcx-precompiles/NOTICE) (the XDCx ring-signature and bulletproof precompiles at 0x1e and 0x28, ported from XDPoSChain) is **LGPL-3.0-or-later** and is not part of the dual license. XDC needs it to validate its history, so the default build links it. `RUSTFLAGS="--cfg xone_no_xdcx_privacy"` leaves it out.

## Acknowledgements

[XDPoSChain / geth-XDC](https://github.com/XinFinOrg/XDPoSChain), [go-ethereum](https://github.com/ethereum/go-ethereum), [reth](https://github.com/paradigmxyz/reth), [Erigon](https://github.com/erigontech/erigon), [revm](https://github.com/bluealloy/revm), [Alloy](https://github.com/alloy-rs/alloy) and [rustls](https://github.com/rustls/rustls). xOne is measured against them and built on their work.
