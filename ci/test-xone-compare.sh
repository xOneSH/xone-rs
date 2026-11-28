#!/usr/bin/env bash
# Failing fixtures for ops/xone-compare.py (issue #711): fake nodes on loopback.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
T=$(mktemp -d); trap 'kill $pid 2>/dev/null; rm -rf "$T"' EXIT
PORTS=$T/ports python3 -I - <<'P' &
import http.server, json, threading
import os
ports = []
def node(port, chain, head, fork_at=None, tag="a"):
    def h(n):
        return "0x%064x" % (n if fork_at is None or n < fork_at else n + 1000)
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            q = json.loads(self.rfile.read(int(self.headers["content-length"])))
            m, p = q["method"], q["params"]
            r = {"eth_chainId": chain, "eth_blockNumber": hex(head)}.get(m)
            if m == "eth_getBlockByNumber":
                r = {"hash": h(int(p[0], 16))}
            self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": 1, "result": r}).encode())
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    ports.append(s.server_address[1])
    threading.Thread(target=s.serve_forever, daemon=True).start()
node(18701, "0x33", 1000)                 # old
node(18702, "0x33", 990)                  # same chain, 10 behind
node(18703, "0x34", 1000)                 # other chain id
node(18704, "0x33", 1000, fork_at=500)    # same ids, different blocks from 500
node(18705, "0x33", 700)                  # 300 behind
open(os.environ["PORTS"], "w").write(" ".join(map(str, ports)))
threading.Event().wait()
P
pid=$!
for _ in $(seq 50); do [ -s "$T/ports" ] && break; sleep 0.1; done
read -r P1 P2 P3 P4 P5 < "$T/ports" || true
C="ops/xone-compare.py --old http://127.0.0.1:$P1"
$C --new http://127.0.0.1:$P2 >/dev/null || fail "matching nodes refused"
ok "same chain, same hashes, small lag: pass"
out=$($C --new http://127.0.0.1:$P3 || true); [[ $out == *"chain id differs"* ]] || fail "chain id: $out"
ok "a different chain id fails before any block is compared"
out=$($C --new http://127.0.0.1:$P4 || true); [[ $out == *"differs"* ]] || fail "fork: $out"
ok "a different block hash fails"
out=$($C --new http://127.0.0.1:$P5 || true); [[ $out == *"blocks behind"* ]] || fail "lag: $out"
ok "a node too far behind fails"
$C --new http://127.0.0.1:1 >/dev/null && fail "unreachable passed"
ok "an unreachable node fails"
