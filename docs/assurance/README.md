# Assurance checks (CI rows)

The rebuild plan R3 rules as checks that fail. GitHub Actions is on a billing hold, so every command below
is run locally; `.github/workflows/ci.yml` runs the same commands. Toolchain: stable 1.94.0
(`rust-toolchain.toml`). Date of the runs: 2026-11-11.

## R3 rule 1 and 2: mechanism per rule

Lints live in `[workspace.lints]` (root `Cargo.toml`). A crate opts in with `[lints] workspace = true`.
Opted in (the `RULE_CRATES` of `ci/check-fixtures.sh`): `xone-chainspec`, `xone-consensus`, `xone-evm`, `xone-state`, `xone-primitives`, `xone-signer`, `xone-net`, `xone-executor`, `xone-sync`, `xone-snap`, `xone-builder`, `xone-rpc`.
`disallowed-*` lists are in `clippy.toml` of each opted-in crate; `ci/rule2.clippy.toml` is the master copy
and `ci/check-fixtures.sh` fails if a copy differs. (A root `clippy.toml` would also hit `build.rs`,
`sim` and the spikes, which read the environment on purpose.)

| Rule | Mechanism at 1.94.0 | Fixture (`ci/fixtures/`) |
|---|---|---|
| `unsafe_code` (rule 1) | rustc lint `unsafe_code = "forbid"` | `unsafe-code` |
| `unwrap_used` | clippy restriction lint | `unwrap-used` |
| `expect_used` | clippy restriction lint | `expect-used` |
| `unwrap_or_default` | **The lint of that name does not ban the call**: it is a style lint that recommends it. The ban is `disallowed-methods` for `Option::unwrap_or_default` and `Result::unwrap_or_default`. The lint is also set to deny. | `unwrap-or-default` |
| `.ok()` on a dropped `Result` | `clippy::unused_result_ok` (restriction, exists at 1.94.0) | `unused-result-ok` |
| `as` numeric casts | `clippy::as_conversions` (all `as`, not only numeric) | `as-conversions` |
| `std::env::var` | `disallowed-methods`: `var`, `var_os`, `vars`, `vars_os` | `env-var`, `env-var-os` |
| `OnceLock`, `LazyLock` | `disallowed-types` (also `OnceCell`, `LazyCell`) | `once-lock`, `lazy-lock` |
| `static mut` | Use needs `unsafe`, which `unsafe_code = forbid` rejects (fires). A bare declaration compiles, so `ci/check-globals.sh` greps it. No Clippy lint bans the declaration. | `static-mut` (clippy), `globals-grep/static-mut-decl.rs` (grep) |
| `lazy_static`, `once_cell` | grep in `ci/check-globals.sh` (a `disallowed-types` entry for a crate that is not a dependency is itself a Clippy error) | `globals-grep/lazy-static.rs`, `globals-grep/once-cell.rs` |

Each fixture is one `lib.rs` whose first line is `// expect: <text>`. `ci/check-fixtures.sh` builds it in a
throwaway crate with the lint tables copied from the root manifest, requires `cargo clippy -D warnings`
to fail and the output to contain `<text>`. A clean control file must pass, so the failures are the rules.

Command: `ci/check-fixtures.sh` (also runs the layering fixtures, `check-globals.sh`, and
`cargo clippy --locked --all-targets -p <crate> -- -D warnings` for each opted-in crate).

Rule 3 (typed "missing"), rule 4 (sync consensus, two traits) and the `sanitizer`/`loom` half of rule 5 are
design rules without a mechanical check here.

## Allow count in the rule crates

Where code broke a rule it was fixed if that kept behaviour bit for bit (`as u128` to `u128::from`,
`bool as u8` to `u8::from`, `len() as u64` to `u64::try_from`). Otherwise there is one `#[allow]` with its reason on the line.
Consensus and EVM behaviour is unchanged.

| Crate | Per-site allows in `src/` | Test-only allows | Sites |
|---|---:|---:|---|
| xone-chainspec | 3 | 2 | `as_conversions` (enum index), `expect_used` in `spec()` (embedded table, loaded by a test), `unwrap_or_default` (absent genesis `code`); tests: `XONE_BLESS` `env::var_os` x2 |
| xone-consensus | 4 | 0 | `as_conversions` x2 (enum discriminant), `unwrap_or_default` x2 (absent lock QC encodes as zero ref; `take(8)` is always 8 bytes) |
| xone-evm | 2 | 3 files | `unwrap_or_default` (no blob gas price is zero), `as_conversions` (`i64` refund counter to `u64`); 3 integration-test files |
| xone-state | 1 | 4 files + 1 module | `unwrap_or_default` (unset slot reads zero); integration tests and `tests/common` |
| xone-primitives | 1 | 2 files | `as_conversions` (`#[repr(u16)]` enum id); `unwrap`/`expect` in 2 integration-test files |
| xone-signer | 0 | 4 files | `unwrap`/`expect` in 3 integration-test files and `tests/common` |
| Total | 11 | 2 sites + 14 files | |

`allow-unwrap-in-tests` and `allow-expect-in-tests` are set in `clippy.toml` for `#[test]` and `cfg(test)` code.
Integration-test files have a file-level allow, because Clippy does not treat their helper functions as tests.

Open item for the integrator: `Reader::u64` in `xone-consensus` decodes with `try_into().unwrap_or_default()`.
The default is unreachable today, but a short read would decode as zero. Change it to a typed error when the
safety-record format is next touched (not done here: no behaviour change).

## Layering (the rebuild plan Layout)

Command: `ci/check-layering.sh` (rules in `ci/layering.py`); proof: `ci/check-layering.sh --fixtures`.

- Rank: primitives 0, chainspec 1, state = evm 2, consensus 3, db 4, net = snap = sync 5, builder = rpc 6,
  node 7, `bin/xone` 8. A crate may depend only on a strictly lower rank (normal, build and dev edges).
- `sim/`, `spikes/`, `labs/`, `conformance/` may depend on anything; nothing outside them may depend on them.
  That includes `bin/xone`.
- Allow-list: `crates/<name>` must be one of the names above, `bin/xone` is `xone`. Anything else fails.
- Fixtures (`ci/fixtures/layering/cases.json`): wrong direction, same rank, depending on `sim`, `bin/xone` on a lab,
  an unknown crate, and a good case (db depends on consensus).

Decision on `xone-consensus -> xone-db`: the rebuild plan Layout puts `xone-db` after `xone-consensus`, so the allowed
direction is **db depends on consensus**. Today `xone-consensus` uses `xone_db::{Durability, Cause}`
(`v2/safety.rs`), so the rule has one named exception in `EXCEPTIONS` in `ci/layering.py`, printed on every run
and only for that exact normal edge. The build is not broken. The plan's own sequence diagram has consensus
writing the safety record to the db, so the integrator should choose: move `Durability`, `Cause` and the
`SafetyStore` trait into `xone-consensus` (db implements it) and delete the exception line. Not done here:
it moves types between crates, which is more than an assurance change.

## Supply chain

| Check | Command | Result 2026-11-11 |
|---|---|---|
| cargo-deny 0.20.2 | `cargo deny --locked check` (`deny.toml`) | advisories ok, bans ok, licenses ok, sources ok; duplicate versions warn only |
| cargo-audit 0.23.0 | `cargo audit --deny warnings` (`.cargo/audit.toml`) | pass with three ignores below; without them: 1 vulnerability, 2 unmaintained |

Ignored advisories, each with a reason in the config:
- RUSTSEC-2026-0387: `k256 0.13 -> crypto-bigint 0.5.5` (timing variability). Fix is crypto-bigint 0.7.6,
  which k256 0.13 cannot take. In the `xone` release tree. See the PQ standards and cost lab change. Needs an owner decision.
- RUSTSEC-2024-0436: `paste` unmaintained, a proc-macro behind `alloy-primitives`.
- RUSTSEC-2024-0388: `derivative` unmaintained; in `Cargo.lock` through `ark-ff` but compiled for no target.
  (cargo-audit reads the lockfile; cargo-deny does not report it.)

Licenses: our crates `AGPL-3.0-or-later` (plus a commercial license from xOneSH); dependencies allowed: MIT, Apache-2.0 (and with LLVM exception),
BSD-2/3-Clause, Unicode-3.0, Zlib, CC0-1.0, Unlicense. Other permissive licenses (ISC, MPL-2.0, 0BSD) are not
in the allow list because no package in the tree uses them; add one on first need. Sources: crates.io and the
reth git URL used by `spikes/net` (pinned by revision).

## Unsafe and FFI audit

Command: `ci/unsafe-audit.sh > docs/assurance/unsafe-ffi-audit-2026-11-11.md`. `cargo geiger` is not used
(see the script). Table: [unsafe-ffi-audit-2026-11-11.md](unsafe-ffi-audit-2026-11-11.md). Owner review: pending for every row. `ci/unsafe-audit-drift.py` (CI, `assurance` job) fails when a fresh run lists other packages, versions, unsafe counts or FFI flags than this table; regenerate and keep any owner-review marks.
First-party code: `bin/xone` carries `#![forbid(unsafe_code)]` in `src/main.rs` (it does not opt into the workspace lint set, which would add the clippy denies). The workspace default is `forbid(unsafe_code)`. Two crates instead `deny` it and appear in the table with a non-zero count: `xone-executor` (one token: revm `new_analyzed` in `analysis.rs`) and `xone-db` (six tokens in `mdbx.rs` and `segments.rs`; `libmdbx` still holds the C FFI).
The FFI column is a text heuristic (`extern "..."`, `#[link`, a `links =` key, or a `-sys` package). Native FFI in the tree includes `rustix` / `linux-raw-sys` (via `xone-node`), `libc`, `ring`, `zstd-sys` and `blst`. Some other hits are not native libraries linked on Linux (for example a wasm-only `extern "C"` in `alloy-primitives`).

## Packaged bytes

`ci/qualify-artifact.sh qualify <ledger> <tarball>...` unpacks each release tarball, runs the packaged `xone version`
from the unpacked bytes, checks the build stamp and the ELF arch, and records `sha256  file  stamp` in the ledger.
`ci/qualify-artifact.sh publish <ledger> <file>...` fails for a file whose digest is not in the ledger, so a rebuild
between qualification and publication cannot go out. `ci/test-qualify.sh` holds the failing fixtures (CI `check` job).
With `XONE_CORPUS=conformance/vectors/t8n`, `qualify` also runs every recorded `xone evm t8n` case through the packaged binary and requires its result and post alloc to equal the pinned geth's byte for byte; the ledger line then ends in `corpus=<n>`. Open under the release conformance on packaged bytes issue: a corpus per cryptographic backend row (aarch64, portable paths), failure injection of a missing backend, the container digest.

## Release tree

Command: `ci/check-release-tree.sh` (CI sets `RELEASE_TREE_REQUIRE_CLEAN=1`). It builds `-p xone` in release and checks
(a) `cargo tree -p xone -e features` has no `fault-injection`, `mutants`, `account-ext`, lab or test-only crate,
(b) `nm` and `strings` of the binary show no `xone_sim`, `pq_lab`, `wide_balance_spike`, `net_spike`, `xone_sweep`,
(c) `xone --version` has no `unknown`, and no `-dirty` on a clean tree. On a dirty tree it expects `-dirty` and says
that the clean-tree assertion was not exercised. Build `-p xone`, not the whole workspace: a workspace build
unifies `fault-injection` into `xone-db` for `sim`.

## Miri (R3 rule 5, primitives)

Command: `cargo +nightly miri test -p xone-primitives --lib` (needs `rustup component add miri rust-src --toolchain nightly`).
CI pins `nightly-2026-03-24`, the nightly installed locally (1.96.0-nightly). Local result: 8 passed, 0 failed,
850 s (the k256 sign and recover test is most of it). The integration tests (`tests/vectors.rs`, `tests/wide_balance.rs`)
were NOT run under miri: they open vector files, which miri isolation rejects (`open not available when isolation is enabled`),
and a run with `-Zmiri-disable-isolation` was not attempted because of the time. `xone-consensus` miri is not in CI yet. The CI miri job runs nightly only, 60 min cap.

## Not covered

SBOM and build provenance are done by `ci/release.sh` (see Release build below); the reproducible-build hash on a second builder, CI on GitHub
(billing hold), `fuzz/`, the sanitizer or `loom` runs of rule 5, rules 3 and 4 as checks.
`cargo auditable build` embeds the dependency list in the binary: it needs `cargo install cargo-auditable --locked`,
the release build to go through it, and `cargo audit bin target/release/xone` in CI. An SBOM needs `cargo cyclonedx`
or `cargo sbom`, and provenance needs a signed attestation from the CI runner, so both wait for CI.

## Mutants and fault hooks

`mutants.toml` scopes `cargo mutants` to `xone-consensus`, `xone-primitives` and `xone-signer`, unit tests only. The `mutants` job of `.github/workflows/ci.yml` runs it nightly in 8 shards of at most 60 minutes and uploads `mutants.out`; surviving mutants are a report, not a failure. It has NOT been run yet (`cargo-mutants` is not installed on the build host and a full run is long). Nothing ships: `cargo-mutants` edits a scratch copy and adds no feature or symbol, and `ci/check-release-tree.sh` check (a) rejects a `mutants` or `fault-injection` feature in `cargo tree -p xone`. The failing cases for that check are `ReleaseTreeFeatureCheck` in `ci/tests/test_gates.py`.

## Release build

Reproducible build, SBOM and provenance rows of the lint, layering and release-tree gates change: `ci/release.sh` builds with `cargo auditable --locked`,
`SOURCE_DATE_EPOCH` = commit time, path remap and no build id; writes a CycloneDX 1.5 SBOM, an in-toto/SLSA v1
provenance file, `SHA256SUMS` and a gpg detached signature. `ci/test-release.sh` runs it in two clones at
different paths (equal binary and tarball hashes on 2026-11-12), `ci/test-packaging.sh` runs shellcheck,
`systemd-analyze verify` and the launcher presets, `ci/rehearse-release.sh` runs upgrade and rollback.
Records: `docs/ops/release.md`, `docs/ops/release-rehearsal.md`. Gaps: two builders on separate machines,
a different `CARGO_HOME`, signing key custody (owner), SBOM and provenance not signed beyond `SHA256SUMS`,
no aarch64, no CI run on a tag.

## Code-size budget

`python3 -I ci/loc.py --budget ci/loc-budget.toml` counts non-blank, non-comment Rust lines per crate (tests and generated files excluded) and fails when `xone-consensus`, `xone-evm`, `xone-signer` or `xone-primitives` is above its ceiling (main plus 15 percent). On a pull request the `assurance` job also writes a per-crate line and dependency delta against the merge base to the job summary (`ci/loc.py --base REF`). The failing case is `LocBudgetGate` in `ci/tests/test_gates.py`. Raise a ceiling with a one-line change of `ci/loc-budget.toml`.

## Public ids

`python3 -I ci/check-public-ids.py` fails when public text names a private tracker id (`GAP-`,
`SEC-`, `PERF-`, `XSC-`, `XB-`, `XA-`, `TB-`, `SYNC-`, `XOR-*-` and a number), an issue or pull
request number (after a hash sign, after the word issue or PR, or after a private repository name),
any reference to a private repository of the project (its URL, clone URL or `owner/name` slug; the
public xone-rs is not matched), or a commit of this repository's history. Public text says what was
done in words instead.

Two scopes. The default mode is the normal local gate: top-level `*.md`, `docs/` (without
`docs/plans/` and `docs/prompts/`; `docs/cli/` and `docs/config/schema.json` are the generated help
output) and `ops/**/*.md`. `--full` scans every file of the tree, any type, code comments, scripts
and config included; binary files (a NUL byte in the first 8 KiB, or not UTF-8) are skipped, and
`--exclude PATH` leaves out a path. The public snapshot (`release-v0.2.11/snapshot.sh`) runs
`--full --root <tree> --git-dir <private .git>` on the archived tree after it has removed the
unpublished paths and the recorded raw run outputs (its `EVIDENCE_EXCLUDE` list).

The allowlist is the header of the script: upstream numbers written with the project name
(`geth #n`, `geth-XDC #n`, `XDPoSChain #n`, `go-ethereum #n`, `Besu #n`, `ethereum/<repo>#n`,
`PQAI #n`), block numbers written `block #n` or `headers #n`, CSS colours, the recorded
`--dev.seed` input of `docs/ops/first-mint-local.md`, the fixture commit messages of
`ci/test-check-commits.sh`, and the checker and its own test file. No private commit is allowed.
The failing cases are in `ci/tests/test_check_public_ids.py`.

## Hive conformance counts

`python3 -I ci/check-hive-counts.py` fails when a Hive row of the `## Conformance` table in
`README.md` quotes a passed count that differs from the baseline `gate.py` enforces in
`conformance/hive/expected-failures.json`: rpc-compat, graphql, engine-api, and the devp2p
per-suite counts (discv4, discv5, eth, snap, snap2). The failing cases are in
`ci/tests/test_check_hive_counts.py`. A changed count is recorded in `conformance/hive/README.md`,
then in the baseline, then in `README.md`.

## Dependency deny list (ADR-002)

`deny.toml` `[bans] deny` lists `reth-eth-wire`, `reth-network`, `reth-trie`, `reth-provider`, `reth-evm`, `reth-chainspec` and `evm2`, and forbids a second `revm` version. `ci/check-deny-fixtures.sh` (CI `assurance` job) builds a throwaway workspace per crate, requires `cargo deny check bans` to fail and name it, and requires a clean control to pass.

## Fuzz targets

`fuzz/` is its own workspace of 15 cargo-fuzz targets. `ci/fuzz-nightly.sh [seconds] [target ...]`
builds them all and runs each for a fixed time; it fails on a crash and leaves the input in
`fuzz/artifacts/<target>/`. `.github/workflows/fuzz.yml` runs it every night (03:47 UTC, 300 s per
target) and on `workflow_dispatch`. A crash input becomes a regression test in the crate that owns
the parser. The script needs cargo-fuzz, a nightly toolchain and a C++ compiler.

| Target | Parser |
|---|---|
| `net_status`, `net_chain`, `net_bft` | eth status, chain and BFT wire messages |
| `keystore_decrypt` | keystore-v3 unlock |
| `primitives_decode` | header, V2 extra data, QC, TC, vote, timeout |
| `snap_messages` | snap/1 messages |
| `mdbx_codec` | persisted MDBX and segment codecs |
| `rpc_params` | JSON-RPC positional params and scalar parsers |
| `engine_payload` | Engine `newPayload` payload and `PayloadAttributes` JSON, versions 1 to 6 |
| `era1_read` | era1 / e2store files, then `verify` and `parts_of` |
| `enr_record` | ENR text records |
| `enrtree_entry` | enrtree root, branch, link and URL records |
| `pooled_hashes` | `NewPooledTransactionHashes`, custody bitmap, blob-tx probe |
| `genesis_json` | genesis JSON, state root, header |
| `bootstrap_pins` | bootstrap pins file |
| `consensus_cert` | QC and TC decode, canonical re-encode, `verify_qc`, `verify_tc` and the SyncInfo TC check at several thresholds |
| `consensus_header` | `HeaderVerifier::verify` on a V1 and a V2 chain, headers and V1/V2 contexts built from the input |
| `txpool_add` | raw transactions through `Pool::add_raw` and a reset, `stats` against `content` |

First local run (2026-11-19, `FUZZ_JOBS=4`, 120 s per new target, no crash): `rpc_params` 6.7 M execs,
`engine_payload` 6.7 M, `era1_read` 23 M, `enr_record` 20 M, `enrtree_entry` 7.0 M, `pooled_hashes` 30 M,
`genesis_json` 6.9 M, `bootstrap_pins` 7.7 M. Longer runs are the nightly job's work.

10-minute run of all 15 targets (2026-11-20, `FUZZ_JOBS=2`, niced, 600 s each), executions in millions:
`snap_messages` 137, `pooled_hashes` 111, `net_chain` 84, `enr_record` 68, `era1_read` 61,
`primitives_decode` 48, `enrtree_entry` 27, `net_status` 25, `net_bft` 20, `keystore_decrypt` 19,
`rpc_params` 15, `genesis_json` 10, `mdbx_codec` 10, `engine_payload` 6.6, `bootstrap_pins` 6.4. One
finding: `net_chain` accepted an empty string for the optional body withdrawals and re-encoded it
shorter (fixed, regression test in `xone-net/tests/wire.rs`); after the fix `net_chain` ran
10 min clean.

Audit round 2 (2026-11-20): three targets added, 300 s each (`consensus_cert` 20 M execs, `txpool_add` 0.1 M, `consensus_header` 0.1 M), no crash.

## Static analysis pass

`ci/static-analysis.sh` runs clippy pedantic (per-lint counts), cargo-audit, cargo-deny and the unsafe inventory drift check in one command. Result and triage of the 4,477 pedantic sites: `docs/security/static-analysis-2026-11-20.md` (0 defects).
