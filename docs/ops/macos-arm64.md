# Native macOS arm64 follower binaries (#309)

`ci/release-macos.sh` builds `aarch64-apple-darwin` when run on a macOS arm64 host. This repository does not add a GitHub Actions workflow for that build.

## Checklist (operator)

1. On a macOS arm64 machine with the pinned toolchain from `rust-toolchain.toml` (1.94.0):

   ```
   ci/release-macos.sh
   ```

   This writes `dist/xone-<version>-darwin-arm64.tar.gz` plus SHA256SUMS.

2. `xone version` on that host must print the same `xone/v…` stamp as the Linux musl build of the same tag.
3. Compare the fixture / genesis state-root the macOS binary reports against the Linux musl binary of the same commit (`xone evm` t8n or a short fixture). They must match; a mismatch is a release blocker.
4. Sign the SUMS with the same release key used for musl assets.
5. Attach the tarball, SUMS and signature to the GitHub release. Record the digest; do not invent one here.

The script refuses to run on a non-Darwin host so a Linux box cannot emit a fake macOS artifact.
