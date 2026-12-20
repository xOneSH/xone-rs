#!/usr/bin/env bash
# Test for ci/check-tls-builders.sh: the real tree passes; a seeded violation above a
# #[cfg(test)] line fails; the same line below it passes; a Refusals::report call with
# another clock fails.
set -euo pipefail
cd "$(dirname "$0")/.."
ci/check-tls-builders.sh >/dev/null || { echo "FAIL: real tree does not pass" >&2; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/crates/demo/src" "$T/bin" "$T/labs"
call='let _ = rustls::ClientConfig::builder_with_provider(p);'
run() { TLS_GATE_ROOT=$T ci/check-tls-builders.sh 2>&1; }

printf 'fn f() { %s }\n#[cfg(test)]\nmod t {}\n' "$call" > "$T/crates/demo/src/lib.rs"
if run >/dev/null; then echo "FAIL: direct builder above cfg(test) passed" >&2; exit 1; fi
echo "ok: direct builder in non-test code fails"

printf 'fn f() {}\n#[cfg(test)]\nmod t { fn g() { %s } }\n' "$call" > "$T/crates/demo/src/lib.rs"
run >/dev/null || { echo "FAIL: direct builder below cfg(test) failed" >&2; exit 1; }
echo "ok: direct builder in a cfg(test) module passes"

mkdir -p "$T/crates/demo/tests"
printf 'fn g() { %s }\n' "$call" > "$T/crates/demo/tests/t.rs"
run >/dev/null || { echo "FAIL: tests/ directory failed" >&2; exit 1; }
echo "ok: tests/ directory passes"

printf 'fn f() { R.report("x", e, std::time::SystemTime::now()); }\n' > "$T/crates/demo/src/lib.rs"
if run >/dev/null; then echo "FAIL: wrong refusal clock passed" >&2; exit 1; fi
printf 'fn f() { R.report("x", e, xone_tls::monotonic_s()); }\n' > "$T/crates/demo/src/lib.rs"
run >/dev/null || { echo "FAIL: monotonic_s call failed" >&2; exit 1; }
echo "ok: Refusals::report clock is checked"

printf '#[cfg(test)]\nfn helper() {}\nfn f() { %s }\n' "$call" > "$T/crates/demo/src/lib.rs"
if run >/dev/null; then echo "FAIL: builder below a cfg(test) fn passed" >&2; exit 1; fi
echo "ok: a cfg(test) fn does not end the scan"

printf 'fn f() {\n    R.report(\n        "x",\n        e,\n        std::time::SystemTime::now(),\n    );\n}\n' > "$T/crates/demo/src/lib.rs"
if run >/dev/null; then echo "FAIL: split wrong refusal clock passed" >&2; exit 1; fi
printf 'fn f() {\n    R.report(\n        "x",\n        e,\n        xone_tls::monotonic_s(),\n    );\n}\n' > "$T/crates/demo/src/lib.rs"
run >/dev/null || { echo "FAIL: split monotonic_s call failed" >&2; exit 1; }
echo "ok: a split Refusals::report call is checked"
