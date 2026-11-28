#!/usr/bin/env bash
# Failing fixtures for ops/check-monitoring.py (issue #696): a fake node and a fake Prometheus on loopback.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
python3 -I - <<'P' &
import http.server, json, threading
class N(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"xone_head_block_number 5\n")
def metrics_of_dashboards():
    import glob, re
    names = set()
    for f in glob.glob("ops/grafana/*.json") + glob.glob("ops/grafana/dashboards/*.json"):
        for p in json.load(open(f)).get("panels", []):
            for t in p.get("targets", []):
                names |= set(re.findall(r"(?<![A-Za-z0-9_])xone_[a-z0-9_]+", t.get("expr", "")))
    # a histogram family is exported as its base name
    return sorted({re.sub(r"_(bucket|sum|count)$", "", n) if n.endswith(("_bucket", "_sum", "_count")) and n.startswith(("xone_block_import_seconds", "xone_rpc_request_duration_seconds")) else n for n in names})
class Full(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = "xone_head_block_number 5\n" + "".join(f"# TYPE {n} gauge\n" for n in metrics_of_dashboards())
        self.send_response(200); self.end_headers(); self.wfile.write(body.encode())
def prom(port, node_port, health, series):
    class P(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if "/targets" in self.path:
                b = {"data": {"activeTargets": [{"labels": {"job": "xone", "instance": f"127.0.0.1:{node_port}"},
                     "scrapeUrl": f"http://127.0.0.1:{node_port}/metrics", "health": health}]}}
            else:
                b = {"data": {"result": [{"value": [0, "5"]}] if series else []}}
            self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(b).encode())
    return http.server.HTTPServer(("127.0.0.1", port), P)
srvs = [http.server.HTTPServer(("127.0.0.1", 18601), N), prom(18602, 18601, "up", True), http.server.HTTPServer(("127.0.0.1", 18606), Full), prom(18607, 18606, "up", True),
        prom(18603, 18699, "up", True), prom(18604, 18601, "up", False), prom(18605, 18601, "down", True)]
for s in srvs[1:]: threading.Thread(target=s.serve_forever, daemon=True).start()
srvs[0].serve_forever()
P
pid=$!; trap 'kill $pid 2>/dev/null' EXIT
sleep 1
C=ops/check-monitoring.py
D=$(mktemp -d); trap 'kill $pid 2>/dev/null; rmdir "$D"' EXIT   # no dashboards: the steps below test the Prometheus path only
$C --node 127.0.0.1:18601 --dashboards "$D" --prometheus http://127.0.0.1:18602 >/dev/null || fail "healthy path refused"
ok "healthy node, target and series pass"
out=$($C --node 127.0.0.1:18601 --dashboards "$D" --prometheus http://127.0.0.1:18603 || true); [[ $out == *"not port 18601"* ]] || fail "wrong scrape port not diagnosed: $out"
ok "wrong scrape port is diagnosed"
out=$($C --node 127.0.0.1:18601 --dashboards "$D" --prometheus http://127.0.0.1:18604 || true); [[ $out == *"dashboard would be empty"* ]] || fail "empty dashboard passed: $out"
ok "an empty dashboard cannot pass"
out=$($C --node 127.0.0.1:18601 --dashboards "$D" --prometheus http://127.0.0.1:18605 || true); [[ $out == *"is down"* ]] || fail "down target passed: $out"
ok "a target that is down fails"
$C --node 127.0.0.1:18609 --dashboards "$D" --prometheus http://127.0.0.1:18602 >/dev/null && fail "unreachable node passed"
ok "unreachable node fails; the script only sends GET requests"
out=$($C --node 127.0.0.1:18601 --prometheus http://127.0.0.1:18602 || true); [[ $out == *"does not export"* ]] || fail "a dashboard metric the node lacks passed: $out"
ok "a panel metric the node does not export fails"
$C --node 127.0.0.1:18606 --prometheus http://127.0.0.1:18607 >/dev/null || fail "a node that exports every panel metric was refused"
ok "a node that exports every panel metric passes"
