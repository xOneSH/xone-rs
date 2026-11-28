# Continuous fuzzing

GAP-1261 (#2970). The cargo-fuzz targets in `fuzz/` (22 targets: P2P decoders, NAT gateway replies, the asmap file, snap messages, RPC params, keystore unlock, MDBX codecs, Engine payloads, consensus headers and certificates) are built for OSS-Fuzz, or ClusterFuzzLite as the fallback, by one script.

| Path | Use |
|---|---|
| `fuzz/oss-fuzz/build.sh` | Builds every target with `cargo fuzz build -O --debug-assertions`, copies each binary, its seed corpus (`fuzz/corpus/<target>/`, generated keystore seeds) and its dictionary (`fuzz/dict/`) to `$OUT` |
| `fuzz/oss-fuzz/project.yaml`, `Dockerfile` | The `projects/xoners/` files for google/oss-fuzz |
| `.clusterfuzzlite/` | The same build from the checkout itself (batch fuzzing on a self-hosted runner) |

Submitting `projects/xoners/` to google/oss-fuzz needs a public repository and a primary contact; both are owner actions (#2936).

## Run the build locally

In the OSS-Fuzz builder image:

```sh
docker build -t xoners-cflite -f .clusterfuzzlite/Dockerfile .
docker run --rm -v "$PWD/out:/out" xoners-cflite compile
```

On the host (nightly or `RUSTC_BOOTSTRAP=1`, cargo-fuzz, clang, zip):

```sh
mkdir -p /tmp/out && OUT=/tmp/out SRC="$(dirname "$PWD")" fuzz/oss-fuzz/build.sh   # checkout dir named xoners
/tmp/out/net_status -max_total_time=10 -dict=/tmp/out/net_status.dict
```

## Reproduce a crash report

1. Download the test case from the report.
2. `cd fuzz && cargo +nightly fuzz run <target> <testcase>` reproduces it with the same sanitizer.
3. Fix it, then add the test case as a unit test in the crate that owns the decoder (one regression test per crash) and to `fuzz/corpus/<target>/`.

Crash reports are security reports: they go through `SECURITY.md`, not public issues.
