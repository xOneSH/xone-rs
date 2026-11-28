#!/usr/bin/env bash
# Native Windows follower zip (#538). Must run on Windows.
set -euo pipefail
cd "$(dirname "$0")/.."
# #2383: the workspace .cargo/config.toml points CC at a POSIX wrapper. This
# script is native MSVC; do not use that wrapper (or its -DUSE_ASM_X86_64).
export CC="${CC:-cl}"
export CXX="${CXX:-cl}"
os=$(uname -s 2>/dev/null || echo unknown)
case "$os" in
  *MINGW*|*MSYS*|*CYGWIN*|Windows_NT) ;;
  *)
    if [ "${OS:-}" = "Windows_NT" ]; then :; else
      echo "release-windows: run on Windows (got $os). See docs/ops/windows.md." >&2
      exit 1
    fi
    ;;
esac
target=x86_64-pc-windows-msvc
rustup target add "$target"
cargo build --release --locked -p xone --target "$target" --no-default-features
bin=target/$target/release/xone.exe
[ -f "$bin" ] || { echo "release-windows: missing $bin" >&2; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"/\1/p' bin/xone/Cargo.toml | head -1)
name="xone-${version}-windows-x64"
dest=dist/$name
rm -rf "$dest"
mkdir -p "$dest"
cp "$bin" "$dest/xone.exe"
stamp=$("$dest/xone.exe" version 2>/dev/null | head -1 || true)
echo "stamp: ${stamp:-unknown}"
(cd dist && if command -v powershell >/dev/null 2>&1; then
  powershell -Command "Compress-Archive -Path '$name' -DestinationPath '$name.zip' -Force"
else
  zip -r "${name}.zip" "$name"
fi)
(cd dist && if command -v sha256sum >/dev/null 2>&1; then sha256sum "${name}.zip"; else certutil -hashfile "${name}.zip" SHA256; fi | tee "${name}.zip.sha256")
echo "wrote dist/${name}.zip"
