# Optional faster release builds

The published `xone` tarball is still the portable `release` profile: thin LTO, one codegen unit, no `target-cpu`. That path is unchanged (`docs/ops/release.md`, `ci/release.sh`).

For local or operator builds that can spend longer at link time, the workspace has a `maxperf` profile (fat LTO, one codegen unit), the same shape as Reth's `maxperf`. It is not the default.

## Fat LTO

```sh
ci/build-maxperf.sh
```

writes `target/maxperf/xone`. Measure all five the throughput and latency parity issue fixtures (or an equivalent local replay) against a `release` binary on the same host before keeping this as an operator artifact. Keep it only if the compute fixture moves by more than host noise (about 10 %).

## `target-cpu=x86-64-v3`

```sh
ci/build-maxperf.sh --cpu-v3
```

adds `-C target-cpu=x86-64-v3` (Haswell-class and later: AVX2, BMI2). This binary will not start on older CPUs. It is a separate artefact, never the portable default.

## PGO

`ci/build-maxperf.sh --pgo-help` prints the `cargo pgo` steps. Training belongs on the five the throughput and latency parity issue fixtures, or on an equivalent engine-API replay, on the same host that will run the binary. This repository does not train or ship a PGO binary in `ci/release.sh`.

The optional JIT backend issue JIT named in the compute fixture interpreter gap issue stays on hold.


## libsecp256k1 x86_64 assembly

`.cargo/config.toml` points `CC` at `scripts/cc-secp-asm.sh`. On x86_64
Linux and macOS, that wrapper adds `-DUSE_ASM_X86_64` only when compiling a
`secp256k1-sys` C file, so libsecp256k1 uses the assembly in
`scalar_4x64_impl.h`. Other C crates are unchanged. The define does not
apply to field multiplication: `fe_mul_inner` stays on the int128 C path
in `field_5x52_int128_impl.h`.

MSVC builds must not use the wrapper (`ci/release-windows.sh` exports `CC=cl`).

Measure the box-local engine-replay (or the throughput and latency parity issue fixtures) before and after
on the same host. Do not assume a speed-up: sender recovery may already
overlap execution, and the top profile symbol on swap blocks is
field multiplication, which this define does not change.

## What this does not change

- `ci/release.sh` and the musl tarballs still use `--release`.
- Default features, jemalloc, and the size budget in `ci/check-release-tree.sh` are unchanged.
