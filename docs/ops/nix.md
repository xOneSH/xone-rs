# Pinned Nix build (#545)

`flake.nix` is the entry point. It reads `rust-toolchain.toml` (currently 1.94.0) and supplies pkg-config, OpenSSL, clang, cmake, git and Python.

## Checklist

1. Install Nix with flakes enabled.
2. In a clean checkout: `nix flake lock` and commit `flake.lock` (locked inputs). This file is not invented in the first commit: a lock without `nix flake lock` would be a fabricated hash.
3. `nix develop -c cargo build --locked -p xone`
4. Qualify the resulting binary with `ci/qualify-artifact.sh` the same way as a musl release build.
5. `nix develop` should refuse to proceed if lock inputs cannot be fetched (network interruption): rerun when the registry is reachable.

Generated binaries still have to pass the existing release qualification (`ci/check-release-tree.sh`, `ci/qualify-artifact.sh`). The flake does not change consensus rules.
