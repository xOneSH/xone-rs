# Profile-guided release build (#537)

`ci/pgo-build.sh` produces an instrumented or PGO-optimized `xone` and writes `dist/pgo/provenance.txt` (commit, rustc version, profile path, workload name). It does not record a speedup figure.

## Checklist

1. Run `ci/pgo-build.sh` with `XONE_PGO_WORKLOAD` pointing at a held-out workload that is not the publication benchmark.
2. Build a non-PGO binary of the same commit (`cargo build --release --locked -p xone --no-default-features`).
3. Compare `xone evm t8n` (and any fixture corpus) between the two binaries. Any difference in result or post-alloc is a release blocker.
4. Keep `dist/pgo/provenance.txt` next to the artifact. Do not install analysis tooling on a host that holds a validator key.
5. Any published performance claim must come from a measured run recorded after this script; nothing in this change is a measurement.
