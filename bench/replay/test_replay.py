"""Check: python3 -I bench/replay/test_replay.py"""
import json, os, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from replay import load, replay

seen = []


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen.append(req["method"])
        out = {"jsonrpc": "2.0", "id": req["id"]}
        out.update({"error": {"code": -1, "message": "x"}} if req["method"] == "bad" else {"result": "0x1"})
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


srv = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{srv.server_address[1]}"
with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
    for m in ["eth_blockNumber"] * 5 + ["bad", "eth_sendRawTransaction", "eth_chainId"]:
        f.write(json.dumps({"t": 1, "transport": "http", "method": m, "params": []}) + "\n")
reqs, skipped = load(f.name)
os.unlink(f.name)
assert skipped == 1 and len(reqs) == 7, (skipped, len(reqs))
r = replay(reqs, url, 200.0)
m = r["methods"]
assert m["eth_blockNumber"]["n"] == 5 and m["eth_blockNumber"]["errors"] == 0, m
assert m["bad"]["errors"] == 1 and m["eth_chainId"]["n"] == 1, m
assert "eth_sendRawTransaction" not in seen and len(seen) == 7, seen
# open loop: the schedule, not the replies, sets the send times (7 requests at 200/s span >= 30 ms)
assert r["elapsed_s"] >= 0.03, r
for bad in (0, -1, float("nan"), float("inf")):
    try:
        replay(reqs, url, bad)
        raise AssertionError(bad)
    except ValueError:
        pass
srv.shutdown()
print("ok")
