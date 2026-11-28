#!/usr/bin/env bash
# xone-disk-bench.sh (#645): a bounded storage check before a long sync.
#
#   ops/xone-disk-bench.sh /data/xone [--size 256]     # MiB of scratch data, 16..4096
#
# Writes only its own scratch directory (<dir>/.xone-bench.<pid>), removed at the end and on
# Ctrl-C or TERM; never touches existing files. Measures: synchronous 4 KiB writes (each one
# flushed, like a database commit), sequential write with one final flush, and a sequential
# read of the same data (the page cache is dropped only if run as root, else the read may come
# from memory and is marked so). The report names the device, the workload and these limits.
set -euo pipefail

dir=${1:?usage: xone-disk-bench.sh <dir> [--size MiB]}; shift
size=256
while [ $# -gt 0 ]; do
  case "$1" in
    --size) size=${2:?}; shift ;;
    *) echo "xone-disk-bench: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$size" =~ ^[0-9]+$ ]] && [ "$size" -ge 16 ] && [ "$size" -le 4096 ] || { echo "xone-disk-bench: --size 16..4096 (MiB)" >&2; exit 2; }
[ -d "$dir" ] && [ -w "$dir" ] || { echo "xone-disk-bench: $dir is not a writable directory" >&2; exit 2; }
free=$(df -Pk "$dir" | awk 'NR == 2 { print int($4 / 1024) }')
[ "$free" -gt $((size * 2)) ] || { echo "xone-disk-bench: only $free MiB free in $dir; need twice --size" >&2; exit 2; }

s="$dir/.xone-bench.$$"
mkdir "$s"
cleanup() { rm -rf "$s"; }
trap cleanup EXIT
trap 'echo "xone-disk-bench: cancelled, scratch removed" >&2; exit 130' INT TERM

dev=$(df -P "$dir" | awk 'NR == 2 { print $1 }')
fs=$(stat -f -c %T "$dir" 2>/dev/null || echo "?")
rate() { awk -v b="$1" -v t="$2" 'BEGIN { if (t <= 0) t = 0.001; printf "%.0f", b / 1048576 / t }'; }
now() { date +%s.%N; }

# 1 sync 4 KiB writes: 500 commits, bounded to 60 s
n=500; t0=$(now)
timeout 60 dd if=/dev/zero of="$s/sync" bs=4k count=$n oflag=dsync status=none || true
t1=$(now); done_n=$(( $(stat -c %s "$s/sync" 2>/dev/null || echo 0) / 4096 ))
lat=$(awk -v a="$t0" -v b="$t1" -v n="$done_n" 'BEGIN { if (n == 0) { print "inf"; exit } printf "%.2f", (b - a) * 1000 / n }')

# 2 sequential write, one flush at the end
t0=$(now); dd if=/dev/zero of="$s/seq" bs=1M count="$size" conv=fsync status=none; t1=$(now)
w=$(rate $((size * 1048576)) "$(awk -v a="$t0" -v b="$t1" 'BEGIN { print b - a }')")

# 3 sequential read
cached="may be served from memory (not root)"
if [ "$(id -u)" = 0 ]; then sync; echo 1 > /proc/sys/vm/drop_caches 2>/dev/null && cached="cache dropped"; fi
t0=$(now); dd if="$s/seq" of=/dev/null bs=1M status=none; t1=$(now)
r=$(rate $((size * 1048576)) "$(awk -v a="$t0" -v b="$t1" 'BEGIN { print b - a }')")

verdict=ok; why="suitable for a full node"
if [ "$lat" = inf ] || awk -v l="$lat" 'BEGIN { exit !(l > 10) }'; then verdict=FAIL; why="flushed writes over 10 ms: a network disk or HDD; sync will fall behind"
elif awk -v l="$lat" -v w="$w" 'BEGIN { exit !(l > 2 || w < 100) }'; then verdict=warn; why="slower than SSD class; expect a slow first sync"; fi

cat <<EOT
directory   $dir
device      $dev ($fs)
workload    $done_n x 4 KiB writes each flushed (O_DSYNC); ${size} MiB sequential write + fsync; ${size} MiB sequential read
limits      one run, single thread, no random reads; read $cached; numbers vary with other load
results     flushed write ${lat} ms each; write ${w} MiB/s; read ${r} MiB/s
verdict     $verdict: $why
EOT
[ $verdict != FAIL ]
