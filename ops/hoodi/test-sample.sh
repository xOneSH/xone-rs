#!/usr/bin/env bash
# Offline check of sample.sh and summarize.sh: a stub curl answers from fixed JSON, so no node,
# beacon API or network is needed. Run from the repository root: bash ops/hoodi/test-sample.sh
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/el" "$tmp/cl"
head -c 4096 /dev/zero > "$tmp/el/data"

# The stub reads MODE: "pre" (Electra-shaped block), "gloas" (bid hash only) or "down" (every
# endpoint fails). Requests are matched on the URL and the JSON-RPC method.
cat > "$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
url='' data='{}'
while (($#)); do
    case $1 in
        --max-time|-H) shift 2 ;;
        --data) data=$2; shift 2 ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
[[ $MODE == down ]] && exit 7
hash=0x$(printf 'ab%.0s' {1..32})
method=$(jq -r '.method // empty' <<< "$data")
case "$url|$method" in
    */eth/v1/node/syncing\|) echo '{"data":{"head_slot":"1200","sync_distance":"0","el_offline":false}}' ;;
    */eth/v2/beacon/blocks/1200\|)
        if [[ $MODE == pre ]]; then
            echo "{\"data\":{\"message\":{\"body\":{\"execution_payload\":{\"block_hash\":\"$hash\",\"block_number\":\"1000\"}}}}}"
        else
            echo "{\"data\":{\"message\":{\"body\":{\"signed_execution_payload_bid\":{\"message\":{\"block_hash\":\"$hash\"}}}}}}"
        fi ;;
    http://ref*\|eth_getBlockByHash) echo "{\"result\":{\"hash\":\"$hash\",\"number\":\"0x3e9\"}}" ;;
    http://el*\|eth_getBlockByNumber) echo '{"result":{"number":"0x3e7","hash":"0x01"}}' ;;
    http://el*\|net_peerCount) echo '{"result":"0x19"}' ;;
    *) exit 22 ;;
esac
STUB
chmod +x "$tmp/bin/curl"

sample() {
    PATH="$tmp/bin:$PATH" MODE=$1 CL_URL=http://cl EL_URL=http://el HOODI_RPC=http://ref \
        EL_DATA="$tmp/el" CL_DATA="$tmp/cl" EL_PID=$$ bash "$here/sample.sh"
}
field() { # field <csv line> <1-based column>
    jq -Rr --argjson i "$2" 'split(",")[$i - 1] | ltrimstr("\"") | rtrimstr("\"")' <<< "$1"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
ncols() { awk -F, '{print NF}' <<< "$1"; }

header=$(bash "$here/sample.sh" --header)
[[ $(ncols "$header") == 15 ]] || fail "header has $(ncols "$header") columns"

pre=$(sample pre)
[[ $(ncols "$pre") == 15 ]] || fail "pre: not 15 columns: $pre"
[[ $(field "$pre" 2) == 1200 ]] || fail "pre: head slot"
[[ $(field "$pre" 4) == false ]] || fail "pre: el_offline must be the literal false"
[[ $(field "$pre" 5) == 1000 ]] || fail "pre: CL execution number"
[[ $(field "$pre" 7) == 999 ]] || fail "pre: EL head number"
[[ $(field "$pre" 9) == 1 ]] || fail "pre: lag is CL number minus EL number"
[[ $(field "$pre" 10) == 25 ]] || fail "pre: peer count"
[[ $(field "$pre" 11) =~ ^[0-9]+$ ]] || fail "pre: RSS of a live pid"
[[ $(field "$pre" 13) =~ ^[0-9]+$ ]] || fail "pre: EL datadir bytes"

gloas=$(sample gloas)
[[ $(field "$gloas" 5) == 1001 ]] || fail "gloas: the bid hash resolves through the reference RPC"
[[ $(field "$gloas" 9) == 2 ]] || fail "gloas: lag"

down=$(sample down)
[[ $(ncols "$down") == 15 ]] || fail "down: still one 15-column row"
for i in 2 3 4 5 6 7 8 9 10; do
    [[ -z $(field "$down" "$i") ]] || fail "down: column $i must be blank, got $(field "$down" "$i")"
done

# summarize.sh over a known CSV: 4 samples, one offline, lags 0 1 2 9, peak RSS 2 GiB.
{
    echo "$header"
    echo '"2026-12-16T00:00:00Z","1","0","false","10","0x1","10","0x1","0","5","100","1048576","1","1","1"'
    echo '"2026-12-16T00:05:00Z","2","0","false","11","0x1","10","0x1","1","5","100","2097152","1","1","1"'
    echo '"2026-12-16T00:10:00Z","3","0","true","12","0x1","10","0x1","2","5","100","1048576","1","1","1"'
    echo '"2026-12-16T00:15:00Z","4","0","false","19","0x1","10","0x1","9","5","100","1048576","7","8","1"'
} > "$tmp/run.csv"
out=$(bash "$here/summarize.sh" "$tmp/run.csv" 4)
grep -qx 'samples=4 expected=4 missing=0' <<< "$out" || fail "summary counts: $out"
grep -qx 'el_online_pct=75.00' <<< "$out" || fail "summary online share: $out"
grep -qx 'lag_p50=1 lag_p95=9 lag_max=9' <<< "$out" || fail "summary lag: $out"
grep -qx 'el_peak_rss_kib=2097152' <<< "$out" || fail "summary peak RSS: $out"
grep -qx 'verdict=FAIL' <<< "$out" || fail "summary verdict: $out"

# The collector can see Lighthouse online even when the execution RPC stops answering.
complete='"2026-12-16T00:00:00Z","1","0","false","10","0x1","10","0x1","0","5","100","1048576","1","1","1"'
missing='"2026-12-16T00:05:00Z","2","0","false","","","","","","","100","1048576","1","1","1"'
{
    echo "$header"
    echo "$complete"
    for ((i = 1; i < 288; i++)); do echo "$missing"; done
} > "$tmp/sparse.csv"
out=$(bash "$here/summarize.sh" "$tmp/sparse.csv" 288)
grep -qx 'el_online_pct=100.00' <<< "$out" || fail "sparse summary online share: $out"
grep -qx 'lag_and_rss_samples=1' <<< "$out" || fail "sparse summary coverage: $out"
grep -qx 'verdict=FAIL' <<< "$out" || fail "sparse summary verdict: $out"

{
    echo "$header"
    for ((i = 0; i < 99; i++)); do echo "$complete"; done
    echo "$missing"
} > "$tmp/threshold.csv"
out=$(bash "$here/summarize.sh" "$tmp/threshold.csv" 100)
grep -qx 'verdict=PASS' <<< "$out" || fail "99 percent coverage should pass: $out"
echo "ok: sample.sh and summarize.sh"
