#!/usr/bin/env bash
# Check the host for what a source build of xone needs (issue #631). Check-only by default: it changes nothing.
#   ops/check-build-deps.sh            print what is present and what is missing, with the exact install command
#   ops/check-build-deps.sh --install  run that command (Debian or Ubuntu, as root); it asks first unless --yes is also given
# Needs: a C compiler and make (libmdbx), clang and libclang (bindgen), git, python3, and rustup with the toolchain
# of rust-toolchain.toml. Exit 0: all present. Exit 1: something is missing. Exit 2: unsupported OS (instructions printed).
set -uo pipefail
cd "$(dirname "$0")/.."
osr=${XONE_OS_RELEASE:-/etc/os-release}
id=$(. "$osr" 2>/dev/null; echo "${ID:-unknown} ${ID_LIKE:-}")
want=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
missing=(); pkgs=()
need() { # need <binary> <apt package>
  if command -v "$1" >/dev/null 2>&1; then echo "ok       $1"; else echo "MISSING  $1"; missing+=("$1"); pkgs+=("$2"); fi
}
need cc build-essential; need make build-essential; need clang clang; need git git; need python3 python3
if ldconfig -p 2>/dev/null | grep -q 'libclang' || ls /usr/lib/llvm-*/lib/libclang*.so* >/dev/null 2>&1; then echo "ok       libclang"
else echo "MISSING  libclang"; missing+=(libclang); pkgs+=(libclang-dev); fi
if command -v rustup >/dev/null 2>&1; then
  if rustup toolchain list 2>/dev/null | grep -q "^$want"; then echo "ok       rust $want"
  else echo "MISSING  rust $want (rustup toolchain install $want; running cargo in this directory installs it)"; missing+=("rust-$want"); fi
else echo "MISSING  rustup (https://rustup.rs)"; missing+=(rustup); fi
[ ${#missing[@]} -eq 0 ] && { echo "all build prerequisites present"; exit 0; }
case " $id " in
  *" debian "*|*" ubuntu "*)
    cmd="apt-get install -y $(printf '%s\n' "${pkgs[@]}" | sort -u | tr '\n' ' ')"
    echo "install the missing packages with: sudo $cmd"
    if [ "${1:-}" = "--install" ] && [ ${#pkgs[@]} -gt 0 ]; then
      if [ "${2:-}" != "--yes" ]; then read -r -p "run it now? [y/N] " a; [ "$a" = y ] || { echo "not run"; exit 1; }; fi
      apt-get update && $cmd
    fi
    exit 1 ;;
  *)
    echo "unsupported OS ($id): install by hand a C compiler, make, clang, libclang headers, git, python3 and rustup, then run this script again"
    exit 2 ;;
esac
