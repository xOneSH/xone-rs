#!/usr/bin/env bash
# One-time setup of the verification tools, no root. Pinned versions:
#   Kani 0.68.0 (CBMC 6.11.0)  -> ~/.cargo/bin/cargo-kani, ~/.kani
#   Java 21 (Temurin JRE) and TLA+ tools 1.8.0 -> ${XONE_VERIFY_CACHE:-~/.cache/xone-verify}
# Kani builds xone-db's mdbx-sys with bindgen, which needs libclang and the C headers: set LIBCLANG_PATH to a
# directory with libclang.so (e.g. `pip install --user libclang` puts one under site-packages/clang/native) and
# BINDGEN_EXTRA_CLANG_ARGS="-I/usr/lib/gcc/x86_64-linux-gnu/<N>/include" when stdarg.h is not found.
set -euo pipefail
cache=${XONE_VERIFY_CACHE:-$HOME/.cache/xone-verify}
mkdir -p "$cache"
if ! cargo kani --version 2>/dev/null | grep -q '0.68.0'; then
  cargo install --locked kani-verifier --version 0.68.0
  cargo kani setup
fi
if ! ls -d "$cache"/jdk*/bin/java >/dev/null 2>&1; then
  curl -fsSL "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jre/hotspot/normal/eclipse" | tar xz -C "$cache"
fi
[ -f "$cache/tla2tools.jar" ] ||
  curl -fsSL -o "$cache/tla2tools.jar" https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
cargo kani --version
"$(ls -d "$cache"/jdk*/bin/java | head -1)" -version 2>&1 | head -1
echo "tla2tools: $cache/tla2tools.jar"
