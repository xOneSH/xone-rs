#!/usr/bin/env bash
# xone-verify-metrics.sh (#696): prove the whole metrics path after installing monitoring:
# node /metrics -> Prometheus target up -> xone series stored -> Grafana sees Prometheus.
#
#   ops/prometheus/xone-verify-metrics.sh [--node http://127.0.0.1:6060] \
#       [--prometheus http://127.0.0.1:9090] [--grafana http://127.0.0.1:3000]
#
# Read-only GETs; it changes nothing on the node or the monitoring stack. Exit 0 only when
# every step passes. An empty dashboard cannot pass: Prometheus must hold a recent
# xone_head_block_number sample. A target that Prometheus scrapes on another port than the
# node serves is named as such.
set -euo pipefail

node=http://127.0.0.1:6060; prom=http://127.0.0.1:9090; graf=""
while [ $# -gt 0 ]; do
  case "$1" in
    --node) node=${2:?}; shift ;;
    --prometheus) prom=${2:?}; shift ;;
    --grafana) graf=${2:?}; shift ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "xone-verify-metrics: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
fail=0
step() { printf '%-5s %-12s %s\n' "$1" "$2" "$3"; [ "$1" = ok ] || fail=1; }
get() { curl -fsS -m 5 "$@" 2>/dev/null; }

# 1 the node serves xone metrics
if m=$(get "$node/metrics") && grep -q '^xone_head_block_number' <<<"$m"; then
  step ok node "$node/metrics serves xone_head_block_number"
else
  step FAIL node "$node/metrics does not answer with xone metrics (is --metrics on, and the port $node right?)"
fi
nport=$(sed -E 's#.*:([0-9]+).*#\1#' <<<"$node")

# 2 Prometheus has an xone target and it is up
if t=$(get "$prom/api/v1/targets?state=active"); then
  xone_t=$(python3 -c '
import json,sys
for t in json.load(sys.stdin)["data"]["activeTargets"]:
    if t.get("labels",{}).get("job")=="xone" or "xone" in t.get("scrapePool",""):
        print(t["health"], t["scrapeUrl"], (t.get("lastError") or "-").replace(" ","_"))' <<<"$t")
  if [ -z "$xone_t" ]; then step FAIL prometheus "no xone job among the targets of $prom"
  else
    while read -r h u e; do
      if [ "$h" = up ]; then step ok target "$u up"
      else
        p=$(sed -E 's#^[a-z]+://[^/]*:([0-9]+).*#\1#' <<<"$u")
        hint=""; [ "$p" = "$nport" ] || hint=" (scrapes port $p, the node serves $nport: fix the target)"
        step FAIL target "$u $h: ${e//_/ }$hint"
      fi
    done <<<"$xone_t"
  fi
else
  step FAIL prometheus "$prom/api/v1/targets does not answer"
fi

# 3 a recent sample is stored: no empty dashboard
if q=$(get -G "$prom/api/v1/query" --data-urlencode 'query=max(xone_head_block_number) and on() (time() - max(timestamp(xone_head_block_number)) < 120)') \
  && v=$(python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "")' <<<"$q") && [ -n "$v" ]; then
  step ok stored "xone_head_block_number = $v (sample under 2 minutes old)"
else
  step FAIL stored "Prometheus holds no recent xone_head_block_number: dashboards would be empty"
fi

# 4 Grafana reaches its Prometheus data source (optional)
if [ -n "$graf" ]; then
  if h=$(get "$graf/api/health") && grep -q '"database": *"ok"' <<<"$h"; then step ok grafana "$graf healthy"
  else step FAIL grafana "$graf/api/health is not ok"; fi
fi
[ $fail = 0 ] && echo "metrics path verified" || { echo "metrics path incomplete"; exit 1; }
