#!/usr/bin/env bash
# Summarize a hoodi.csv written by sample.sh against the acceptance rules of run.md: el_offline
# false in at least 99% of the expected samples, p95 head lag at most 2 blocks, maximum head lag at
# most 8, peak EL RSS at most 16 GiB. Require lag and peak RSS in at least 99% of expected
# samples so that sparse observations cannot pass the limits. Use only the selected run window.
# Usage: summarize.sh <hoodi.csv> <expected samples>   (288 for 24 hours at five-minute intervals)
set -euo pipefail

csv=${1:?usage: summarize.sh <hoodi.csv> <expected samples>}
expected=${2:?usage: summarize.sh <hoodi.csv> <expected samples>}
[[ $expected =~ ^[1-9][0-9]*$ ]] || { echo "expected samples must be a positive integer" >&2; exit 2; }

tail -n +2 -- "$csv" | jq -Rrs --argjson expected "$expected" '
  def col($i): .[$i] | if . == null or . == "" then null else . end;
  def two: (. * 100 | round) as $c | "\($c / 100 | floor).\(($c % 100) | tostring | if length == 1 then "0" + . else . end)";
  def nearest_rank($p):
    if length == 0 then null else .[(((length * $p + 99) / 100) | floor) - 1] end;
  [split("\n")[] | select(length > 0) | split(",") | map(ltrimstr("\"") | rtrimstr("\""))] as $rows
  | ($rows | length) as $n
  | ([$rows[] | select(col(3) == "false")] | length) as $online
  | ([$rows[] | select(col(8) != null and col(11) != null)] | length) as $measured
  | ([$rows[] | col(8) | select(. != null) | tonumber] | sort) as $lags
  | ([$rows[] | col(11) | select(. != null) | tonumber] | max) as $rss
  | ($lags | nearest_rank(50)) as $p50
  | ($lags | nearest_rank(95)) as $p95
  | ($online * 100 / $expected) as $pct
  | "samples=\($n) expected=\($expected) missing=\([$expected - $n, 0] | max)",
    "el_online_pct=\($pct | two)",
    "lag_and_rss_samples=\($measured)",
    "lag_p50=\($p50 // "none") lag_p95=\($p95 // "none") lag_max=\($lags | max // "none")",
    "el_peak_rss_kib=\($rss // "none")",
    "verdict=\(if $n <= $expected and $pct >= 99 and $measured * 100 >= 99 * $expected
                  and $p95 != null and $p95 <= 2 and ($lags | max) <= 8
                  and $rss != null and $rss <= 16777216 then "PASS" else "FAIL" end)"
'
