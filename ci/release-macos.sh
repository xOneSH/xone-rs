#!/usr/bin/env bash
# Native aarch64-apple-darwin follower tarball and installer binary (#309).
# Must run on macOS arm64.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Darwin ] || { echo "release-macos: run on macOS" >&2; exit 1; }
[ "$(uname -m)" = arm64 ] || { echo "release-macos: run on arm64 (got $(uname -m))" >&2; exit 1; }
# bin/xone uses version.workspace = true, so the version lives in the root
# [workspace.package] table, not in bin/xone/Cargo.toml.
version=$(awk '
  $0 == "[workspace.package]" { inpkg=1; next }
  inpkg && /^\[/ { exit }
  inpkg && $1 == "version" && $2 == "=" {
    gsub(/"/, "", $3)
    print $3
    exit
  }
' Cargo.toml)
[ -n "$version" ] || { echo "release-macos: could not read workspace version from Cargo.toml" >&2; exit 1; }
target=aarch64-apple-darwin
rustup target add "$target"
cargo build --release --locked -p xone --target "$target" --no-default-features
bin=target/$target/release/xone
[ -x "$bin" ] || { echo "release-macos: missing $bin" >&2; exit 1; }
# Installer name: xone-rs-v<ver>-darwin-arm64. Tarball: xone-<ver>-darwin-arm64.tar.gz
# (a folder of the same name that holds the binary as xone).
name="xone-${version}-darwin-arm64"
bin_name="xone-rs-v${version}-darwin-arm64"
dest=dist/$name
rm -rf "$dest"
mkdir -p "$dest"
cp "$bin" "$dest/xone"
cp "$bin" "dist/${bin_name}"
chmod +x "dist/${bin_name}"
# stamp
stamp=$("$dest/xone" version 2>/dev/null | head -1 || true)
echo "stamp: ${stamp:-unknown}"
tar -C dist -czf "dist/${name}.tar.gz" "$name"
(cd dist && shasum -a 256 "${name}.tar.gz" "$bin_name" | tee SHA256SUMS)
echo "wrote dist/${name}.tar.gz and dist/${bin_name}"
