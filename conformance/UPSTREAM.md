# Upstream ledger

One row per upstream spec, fixture set or test harness that a gate in this repository runs against,
with its pin. Where a pin file or a gate script already holds the value, that file stays the source
of truth and the row names it; `ci/check-upstream.py` fails when the two differ, when a gate pins
or fetches an upstream that has no row, or when a pin file is named by no row. It reads the tree
only, never the network. When a pin moves, change the source, then the row, then rerun the gates
in "Used by".

"Read" is the day the upstream was read for the pin: for an existing pin, the date its source
records (a comment in the pin file, else the commit that set the value); for a pin whose source is
this file, the day of the lookup named in "How the new pins were read".

Rust libraries (reth, revm, alloy and the rest) are pinned by `Cargo.lock` and listed with the
geth-XDC port in `docs/security/upstream-ledger-2026-11-20.md`; they are not repeated here.

## Pins

| Upstream | Pin | Source of truth | Read | Used by | Owner |
|---|---|---|---|---|---|
| `XDCIndia/go-ethereum` (geth-XDC, the oracle of every XDC rule) | `6fc8e8c2088b7f18264f5663036669d04fa7becf` | `conformance/PIN` `conformance/vectors/net/oracle/PIN` `conformance/vectors/wide-balance/oracle/PIN` `crates/xone-consensus/oracle/bft/PIN` `crates/xone-consensus/oracle/reward/PIN` `crates/xone-consensus/oracle/v1/PIN` `crates/xone-consensus/oracle/v2/PIN` `crates/xone-snap/oracle/PIN` `crates/xone-state/oracle/PIN` `crates/xone-sync/oracle/PIN` | 2026-11-11 | `conformance/fetch-geth.sh`, the exporter and `generated/forks.json` (`docs/spec/gen.py` stops on a mismatch), the replay gate (`conformance/harness`), `conformance/rpc-parity`, the vector oracles | conformance owner |
| `XDCIndia/go-ethereum` (geth-XDC legacy pool, txpool oracle) | `18c63c6841d3884d8347269f886460afa2f72235` | `crates/xone-builder/oracle/PIN` | 2026-11-23 | `crates/xone-builder/oracle/run.sh`, which writes `conformance/vectors/txpool/scenarios.json` for `crates/xone-builder/tests/oracle_scenarios.rs` | conformance owner |
| `ethereum/execution-specs` (EEST fixture release) | `tests@v21.0.3` | `conformance/eest/PIN:tag` | 2026-11-25 | `ci.yml` job `eest` (`conformance/eest/fetch.sh`, `conformance/eest/ci.py`, baseline `conformance/eest/baseline.json`); the pin file also holds the tarball sha256 | conformance owner |
| `ethereum/execution-specs` (EEST benchmark release) | `tests-benchmark@v0.0.11` | `conformance/eest-bench/PIN:tag` | 2026-11-26 | `ci.yml` job `eest-bench` (`conformance/eest-bench/fetch.sh`, `run.py`); the pin file also holds the tarball sha256 | conformance owner |
| `ethereum/execution-specs` (EELS simulator images in Hive) | `v21.0.3` | `conformance/hive/run.sh:EELS_TAG` `conformance/hive/evm2-diff.sh:EELS_TAG` | 2026-11-26 | `hive.yml` (`conformance/hive/run.sh`, the `ethereum/eels/consume-*` and `execute-blobs` simulators, `--sim.buildarg tag=`), `conformance/hive/evm2-diff.sh` | conformance owner |
| `ethereum/tests` | `c67e485ff8b5be9abc8ad15345ec21aa22e290d9` | `conformance/ethtests/PIN:tests_commit` | 2026-11-26 | `ci.yml` job `ethtests` (`conformance/ethtests/fetch.sh`, `run.py`) | conformance owner |
| `ethereum/legacytests` | `1f581b8ccdc4c63acf5f2c5c1b155c690c32a8eb` | `conformance/ethtests/PIN:legacy_commit` | 2026-11-26 | `ci.yml` job `ethtests` | conformance owner |
| `ethereum/hive` | `9a8517a3a0d97123806bfed57890d81d658145d8` | `.github/workflows/hive.yml:HIVE_COMMIT` | 2026-11-26 | `hive.yml` (`conformance/hive/run.sh`, `conformance/hive/gate.py`, `conformance/hive/expected-failures.json`) | conformance owner |
| `holiman/goevmlab` | `2a17055533214be24d820e069a0c3b1a1a6f146b` | `conformance/goevmlab/run.sh:GOEVMLAB_COMMIT` | 2026-11-26 | `evmlab.yml` (`conformance/goevmlab/run.sh`) | conformance owner |
| `ethereum/go-ethereum` (the `evm` that goevmlab compares against) | `v1.17.10` | `conformance/goevmlab/run.sh:GETH_VERSION` | 2026-11-26 | `evmlab.yml`, `MODE=geth` | conformance owner |
| `MariusVanDerWijden/tx-fuzz` | `486fa7f13d78980e84a9b8cd3d1d480a4ef624bd` | `ci/soak.sh:TXFUZZ_COMMIT` | 2026-11-26 | `soak.yml` (`ci/soak.sh`) | conformance owner |
| `paradigmxyz/cryo` | `80eedf5355ca7b141d48123126515e6c9dd7d290` | `ci/extractor-compat.sh:CRYO_REV` | 2026-11-26 | `extractor.yml` (`ci/extractor-compat.sh`, `ci/extractor-compat.expected.json`) | conformance owner |
| `ethereum/EIPs` (EIP-8483 text) | `c589aaac4f1efe01237401e7e0be517eda256ce3` | `conformance/hegota-devnet-0/manifest.toml:eip8483_commit` | 2026-12-12 | `conformance/hegota-devnet-0/parity.py` (the manifest also keeps the notes' earlier EIP commit for a re-pin diff) | conformance owner |
| `ethereum/execution-specs` (EELS branch `eips/bogota/eip-8483`) | `a8fb5d463ba3aee0d8df4f7838699997d0a04d60` | `conformance/hegota-devnet-0/manifest.toml:eels_commit` | 2026-12-11 | `conformance/hegota-devnet-0/parity.py` | conformance owner |
| `ethereum/sys-asm` | `fa4dbd67441bbf3ef0dacccb1dbc3b3759b3bb1a` | `conformance/hegota-devnet-0/manifest.toml:sysasm_commit` | 2026-12-11 | `conformance/hegota-devnet-0/parity.py` | conformance owner |
| `ethereum/execution-specs` (hegota-devnet fixture release) | `tests-hegota-devnet@v0.1.0` | `conformance/hegota-devnet-0/manifest.toml:release_tag` | 2026-12-12 | `conformance/hegota-devnet-0/parity.py` (sha256 in the manifest) | conformance owner |
| `ethereum/EIPs` (EIP-8282 and EIP-7732 text) | `c589aaac4f1efe01237401e7e0be517eda256ce3` | `crates/xone-rpc/src/flashbots.rs` (test builder_requests_encode_as_eip8282) | 2026-12-13 | `cargo test -p xone-rpc builder_requests_encode_as_eip8282` | rpc owner |
| `ethereum/EIPs` (EIP-7636 text) | `637db1d1e340f546a7f19ffec53b74a812c9dc69` | `conformance/UPSTREAM.md` | 2026-12-13 | No gate fetches it. The `client` ENR entry (`crates/xone-net/src/discv4.rs`, `crates/xone-node/src/services/net.rs`) follows this text, and the decoded test record of its Test Cases section is in `the_eip_test_record_carries_its_client_entry` (`cargo test -p xone-net the_eip_test_record`). The EIP is Withdrawn at this pin | network owner |
| `ethereum/consensus-specs` (hegota-devnet-0 profile) | `v1.7.0-beta.6` | `conformance/hegota-devnet-0/manifest.toml:consensus_specs` | 2026-12-11 | `conformance/hegota-devnet-0/parity.py` (recorded, not fetched) | conformance owner |
| `ethpandaops/ethereum-package` (Kurtosis package, branch `pq`) | `a2ad4ea0558ef2b8912333d8f09b3579c264c205` | `conformance/pq-devnet-2/networks.toml:package_head` | 2026-12-09 | `conformance/pq-devnet-2/prepare-package.sh`, `pair.sh` with `conformance/pq-devnet-2/kurtosis/template.yaml`, `head-watch.sh` | conformance owner |
| `sigp/lighthouse`, `ethpandaops/pq-devnets` (one CL branch head, image digest and config commit per network) | one per network entry | `conformance/pq-devnet-2/networks.toml` | 2026-12-09 | `conformance/pq-devnet-2/head-watch.sh`, `pair.sh`, `manifest.py check` | conformance owner |
| `ethereum/EIPs` (EIP-8077 text) | `1db69122ac55228c6c88995b260fded00ea6b90b` | `crates/xone-net/src/eth/sender_announce.rs` | 2026-12-13 | `cargo test -p xone-net --test eth_sender_announce`, `cargo test -p xone-builder announce` (devnet version behind `--net.eth-tx-sender-announce`; the EIP ships no vectors) | networking maintainer |
| `ethereum/execution-apis` | `ea956d3f4e433b6896d5d7b23fd0e6f96aef424c` | `conformance/UPSTREAM.md` | 2026-12-12 | No gate reads it at this pin. It is the text that the Engine API and JSON-RPC code cites by file name (`crates/xone-rpc/src/engine.rs`, `docs/ops/ethereum.md`). The Engine API tests are Hive's own simulator code, not spec files. Hive `ethereum/rpc-compat` does read execution-apis tests, but it builds them from the `main` branch when its image is built (the simulator's default `branch=main`; `conformance/hive/run.sh` passes no `branch`), so that suite is not held at this pin | conformance owner |
| `ethereum/builder-specs` | `v0.6.1` | `conformance/UPSTREAM.md` | 2026-12-12 | No gate reads it. Reference pin for the ePBS builder work; v0.6.1 is the latest release and has no Gloas types, so the Gloas names come from the consensus-specs row below (`conformance/epbs-pin.toml`); tag commit `dcd3959805f3863a6c3ca24f3c392800d2deaf2b` | conformance owner |
| `ethereum/consensus-specs` (Gloas ePBS names, EIP-8282 request keys) | `4285d8aeeb2da9b19fa0eb2c80240671601be2ba` | `conformance/epbs-pin.toml:consensus_specs_commit` | 2026-12-15 | `cargo test -p xone-rpc epbs_names_match_the_conformance_pin` (reads the file; fails when the key names or the commit cited in `crates/xone-rpc/src/flashbots.rs` differ). `specs/gloas/beacon-chain.md` at this commit holds `ExecutionRequests` with `builder_deposits` and `builder_exits`. It is not fetched. | rpc owner |
| `ethereum/consensus-specs` (mainnet constants, table below) | `v1.6.1` | `conformance/UPSTREAM.md` | 2026-12-12 | No gate fetches it. The values below were read at this tag, commit `5fa6edcca8ab4cf548653e6680b17b9d3e04d225` | conformance owner |

## Consensus-spec constants xOneRS depends on

Read at `ethereum/consensus-specs` `v1.6.1` (commit `5fa6edcca8ab4cf548653e6680b17b9d3e04d225`), files
`configs/mainnet.yaml` and `presets/mainnet/phase0.yaml`. The execution side of the same schedule
is `crates/xone-chainspec/genesis/ethereum/geth-mainnet-config.json`, a copy of go-ethereum
`params/chainspecs/mainnet.json` (see `crates/xone-chainspec/genesis/ethereum/SOURCE.md`).

| Constant | Value at the pin | xOneRS | Agrees |
|---|---|---|---|
| `SECONDS_PER_SLOT`, `SLOT_DURATION_MS` | 12, 12000 | No slot-time constant in code. Comments in `crates/xone-node/src/services/engine_sync.rs` assume 12 s slots, and the EL fork times agree with 12 s slots (time check below). | yes |
| `SLOTS_PER_EPOCH` (preset) | 32 | Used only in the time check below | yes |
| `DENEB_FORK_EPOCH`, `MAX_BLOBS_PER_BLOCK` | 269568, 6 | `cancunTime` 1710338135, `blobSchedule.cancun.max` 6 | yes |
| `ELECTRA_FORK_EPOCH`, `MAX_BLOBS_PER_BLOCK_ELECTRA` | 364032, 9 | `pragueTime` 1746612311, `blobSchedule.prague.max` 9 | yes |
| `FULU_FORK_EPOCH` | 411392 | `osakaTime` 1764798551 | yes |
| `BLOB_SCHEDULE` first entry | epoch 412672, 15 blobs | `bpo1Time` 1765290071, `blobSchedule.bpo1.max` 15 | yes |
| `BLOB_SCHEDULE` second entry | epoch 419072, 21 blobs | `bpo2Time` 1767747671, `blobSchedule.bpo2.max` 21 | yes |

Time check: with the genesis time 1606824023 that `osakaTime` and `FULU_FORK_EPOCH` give
(1764798551 - 411392 x 32 x 12), every epoch above times 384 s plus that genesis time equals the
fork time in the EL config. The blob target and `baseFeeUpdateFraction` are execution-layer values
(EIP-7840), not consensus-spec constants, so they are not in this table. The fallback values in
`crates/xone-consensus/src/verify/eth_header.rs` (`blob_params`: Cancun 3/6, Prague and later 6/9)
and `crates/xone-rpc/src/json.rs` (`CANCUN_BLOBS`) match the `cancun` and `prague` rows.
`conformance/devnet/genesis.sh` sets 6 s slots for its own local network on purpose; it is not a
mainnet value.

At `v1.7.0-beta.6` (commit `dbc6c68e3607c217009fcec8ef56db3461978ff7`, the hegota-devnet-0
profile) the same constants have the same values; `SECONDS_PER_SLOT` is gone in favour of
`SLOT_DURATION_MS`, and a separate `SLOT_DURATION_MS_EIP8198` (10000) is defined for an EIP that is
not scheduled on mainnet.

## How the new pins were read

On 2026-12-12, with the GitHub API:

- `gh api repos/ethereum/execution-apis/commits/main -q .sha`: `ea956d3f4e433b6896d5d7b23fd0e6f96aef424c` (committed 2026-12-05).
- `gh api repos/ethereum/builder-specs/releases/latest`: tag `v0.6.1`, published 2025-10-31; `gh api repos/ethereum/builder-specs/commits/v0.6.1 -q .sha`: `dcd3959805f3863a6c3ca24f3c392800d2deaf2b`.
- `gh api repos/ethereum/consensus-specs/releases/latest`: tag `v1.6.1` (the latest release that is not a pre-release), published 2025-11-15; `gh api repos/ethereum/consensus-specs/commits/v1.6.1 -q .sha`: `5fa6edcca8ab4cf548653e6680b17b9d3e04d225`. Constants: `gh api 'repos/ethereum/consensus-specs/contents/configs/mainnet.yaml?ref=v1.6.1'` and `.../presets/mainnet/phase0.yaml?ref=v1.6.1`.

## Not tracked

Build and lint tools that the scan of the gate files finds. Each is pinned where it is used and
checked by its own gate; none is an upstream spec or test harness.
Test fixtures under conformance that hold no pin are listed here too.

| Tool | Where | Why not here |
|---|---|---|
| `rhysd/actionlint` | `.github/workflows/ci.yml`, `ci/check-workflows.sh:ACTIONLINT_VERSION` | workflow linter, `ci/check-workflows.sh` |
| `zizmor` | `ci/check-workflows.sh:ZIZMOR_VERSION` | workflow linter, `ci/check-workflows.sh` |
| `rust-lang/mdBook` | `.github/workflows/pages.yml` | builds the operator book |
| `github/codeql-action` | `ci/codeql.sh` | static analysis bundle |
| Test fixture, no upstream | `conformance/pq-devnet-2/tests/fixtures/notes/empty.toml` | empty notes manifest for `conformance/pq-devnet-2/tests/notes-watch.sh`; holds no pin |

## Open items

- Observability event export for Ethereum devnets (an xatu-style event stream for the common
  network observability tools). Not decided: the owner decides whether to add it or to record
  "not now". It belongs with the pq-devnet-2 telemetry gap that is already tracked. Until then
  there is no row for it, because no gate runs such a tool.
- Hive `ethereum/rpc-compat` follows execution-apis `main` (row above). Holding it at the
  execution-apis pin would need `--sim.buildarg branch=<commit>` for that simulator in
  `conformance/hive/run.sh` and a Hive rerun; not done here.
- The go-ethereum chainspec copies under `crates/xone-chainspec/genesis/ethereum/` record the day
  they were fetched (2026-11-16), not a commit.
