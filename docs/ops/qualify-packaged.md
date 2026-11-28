# Conformance on exact packaged bytes and backend failure paths (#62)

The packaged-bytes gate already lives in `ci/qualify-artifact.sh`:

- `qualify` unpacks the musl tarball, checks the static ELF, the `xone/v…` stamp, and optional `XONE_CORPUS` t8n cases against pinned geth outputs, then records the digest in a ledger.
- `publish` refuses any file whose digest is not in that ledger.

`ci/check-backend-failure-paths.sh <xone>` adds the failure-path rows: a file used as `--datadir`, an unwritable datadir, and an unknown `--network` must not start the node.

## Checklist

1. Qualify each musl (and macOS, when present) artifact with `ci/qualify-artifact.sh qualify`, setting `XONE_CORPUS` to the signing/recovery/precompile corpus when that corpus is available.
2. Run `ci/check-backend-failure-paths.sh` on the unpacked `xone` of the same tarball.
3. Keep the ledger next to the release; `ci/qualify-artifact.sh publish` must pass before upload.
4. A live EEST / multi-backend corpus run still needs an operator machine; this change does not invent those results.
