#!/bin/sh
# Compiler wrapper for the x86_64-assembly libsecp256k1 build: when this process compiles a secp256k1-sys C file
# on x86_64 with a GNU/Clang compiler, define USE_ASM_X86_64 so libsecp256k1
# uses the x86_64 assembly in scalar_4x64_impl.h.
#
# This does not change field multiplication. In the vendored libsecp256k1 used
# by secp256k1-sys 0.10 / 0.11, field_5x52_impl.h always includes
# field_5x52_int128_impl.h (the C int128 fe_mul_inner path). The define is
# consulted only in the scalar code.
#
# The wrapper is scoped: it only adds the define when an argument names a
# secp256k1 source file. Other C crates (mdbx-sys, zstd, ring, ...) are
# compiled unchanged. It also stays off for MSVC and non-x86_64 targets.
#
# Invoked as CC via .cargo/config.toml. Do not point $compiler at this script.
set -eu

compiler=cc
if command -v gcc >/dev/null 2>&1; then
  compiler=gcc
elif command -v clang >/dev/null 2>&1; then
  compiler=clang
fi

target="${TARGET:-}"
arch="${CARGO_CFG_TARGET_ARCH:-}"
env_="${CARGO_CFG_TARGET_ENV:-}"

use_asm=0
case "$target $arch" in
  *x86_64*) use_asm=1 ;;
esac
# Host-only builds (build.rs probes) may have an empty TARGET; use uname then.
if [ -z "$target" ] && [ -z "$arch" ]; then
  case "$(uname -m 2>/dev/null || true)" in
    x86_64|amd64) use_asm=1 ;;
  esac
fi
case "$target $env_" in
  *msvc*) use_asm=0 ;;
esac

# The cc crate on MSVC invokes cl.exe-style compilers; never pass -D through
# a cl-incompatible driver we did not intend to wrap.
base=$(basename "$compiler")
case "$base" in
  cl|cl.exe|clang-cl|clang-cl.exe) use_asm=0 ;;
esac

secp=0
for a in "$@"; do
  case "$a" in
    *secp256k1*) secp=1; break ;;
  esac
done

if [ "$use_asm" -eq 1 ] && [ "$secp" -eq 1 ]; then
  exec "$compiler" -DUSE_ASM_X86_64 "$@"
fi
exec "$compiler" "$@"
