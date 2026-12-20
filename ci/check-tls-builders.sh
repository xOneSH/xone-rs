#!/usr/bin/env bash
# TLS call-site gate. Non-test code outside crates/xone-tls must build every rustls config
# from xone_tls::client_builder or server_builder, so each endpoint follows xone_tls::Policy.
# It also checks that each Refusals::report call passes xone_tls::monotonic_s() as the clock.
# Test code is skipped: tests/ and benches/ directories, and each file from its first
# #[cfg(test)] mod line onward (a #[cfg(test)] fn or impl is still scanned).
# Scope: crates, bin and labs. Run it from anywhere; the env
# TLS_GATE_ROOT=<dir> (for ci/test-check-tls-builders.sh) replaces the repository root.
set -euo pipefail
cd "${TLS_GATE_ROOT:-$(dirname "$0")/..}"
bad=0
while IFS= read -r f; do
  out=$(awk '
    # #[cfg(test)] ends the scan only when the next non-attribute line is a mod.
    /^[[:space:]]*#\[cfg\(test\)\]/ { t = 1; next }
    t && /^[[:space:]]*#\[/ { next }
    t && /^[[:space:]]*(pub(\([a-z]+\))? )?mod / { exit }
    { t = 0 }
    /builder_with_provider|builder_with_protocol_versions|builder_with_details|(Client|Server)Config::builder/ {
      printf "%s:%d: direct rustls builder; use xone_tls::client_builder or server_builder\n", FILENAME, FNR }
    # Refusals::report: the clock may sit on a later line when rustfmt splits the call.
    /\.report\("/ || /\.report\($/ { flush(); r = 5; rl = FNR; ok = 0 }
    r > 0 { if (/xone_tls::monotonic_s\(\)/) ok = 1
            if (--r == 0) flush() }
    function flush() { if (rl && !ok) printf "%s:%d: Refusals::report must pass xone_tls::monotonic_s()\n", FILENAME, rl; rl = 0 }
    END { flush() }
  ' "$f")
  if [ -n "$out" ]; then echo "$out" >&2; bad=1; fi
done < <(find crates bin labs -name '*.rs' -not -path '*/target/*' -not -path '*/tests/*' \
  -not -path '*/benches/*' -not -path 'crates/xone-tls/*' | sort)
[ "$bad" = 0 ] || { echo "check-tls-builders: fix the lines above" >&2; exit 1; }
echo "check-tls-builders: ok"
