#!/usr/bin/env bash
# xone-test-alert.sh (#661): send one synthetic alert through Alertmanager and report whether the
# configured receiver accepted it. The receiver's URL or credentials are never printed: on a
# failure, read `docker compose logs alertmanager` yourself.
#   ops/alertmanager/xone-test-alert.sh [--alertmanager http://127.0.0.1:9093] [--wait 60]
set -euo pipefail
am=http://127.0.0.1:9093; wait_s=60
while [ $# -gt 0 ]; do
  case "$1" in
    --alertmanager) am=${2:?}; shift ;;
    --wait) wait_s=${2:?}; shift ;;
    *) echo "xone-test-alert: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
count() { # sum of an Alertmanager counter over integrations
  { curl -fsS -m 5 "$am/metrics" 2>/dev/null || true; } | awk -v m="$1" 'index($0, m "{") == 1 || $1 == m { s += $NF } END { print s + 0 }'
}
curl -fsS -m 5 "$am/-/ready" >/dev/null 2>&1 || { echo "FAIL alertmanager not reachable at $am (started with --profile alerts?)"; exit 1; }
recv=$(curl -fsS -m 5 "$am/api/v2/status" | python3 -c 'import json,sys; c=json.load(sys.stdin)["config"]["original"]; import re; print(re.search(r"route:\s*\n\s*receiver:\s*(\S+)", c).group(1))' 2>/dev/null || echo "?")
if [ "$recv" = none ]; then echo "no receiver enabled (route receiver is 'none'): nothing would be delivered; see ops/alertmanager/alertmanager.yml"; exit 1; fi
sent0=$(count alertmanager_notifications_total); fail0=$(count alertmanager_notifications_failed_total)
now=$(date -u +%Y-%m-%dT%H:%M:%SZ); end=$(date -u -d "+5 min" +%Y-%m-%dT%H:%M:%SZ)
curl -fsS -m 5 -H 'content-type: application/json' "$am/api/v2/alerts" -d "[{\"labels\":{\"alertname\":\"XoneTestAlert\",\"severity\":\"info\",\"instance\":\"$(hostname -s)\"},\"annotations\":{\"summary\":\"xOne alert delivery test: no action needed\"},\"startsAt\":\"$now\",\"endsAt\":\"$end\"}]" >/dev/null
for _ in $(seq "$wait_s"); do
  sleep 1
  sent=$(count alertmanager_notifications_total); failed=$(count alertmanager_notifications_failed_total)
  if [ "${failed%.*}" -gt "${fail0%.*}" ]; then echo "FAIL the receiver '$recv' refused the test alert (check its URL or credentials; details in the alertmanager log)"; exit 1; fi
  if [ "${sent%.*}" -gt "${sent0%.*}" ]; then echo "ok   test alert delivered to receiver '$recv'"; exit 0; fi
done
echo "FAIL no delivery within ${wait_s}s (group_wait is 10s; is the route right?)"; exit 1
