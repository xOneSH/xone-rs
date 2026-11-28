#!/usr/bin/env python3
"""xone-dashboard.py (#731): an optional local, read-only overview page for one xone node.

    ops/xone-dashboard.py [--rpc http://127.0.0.1:8545] [--datadir /data/xone/NAME] [--port 8080]
                          [--listen 127.0.0.1]

Open http://127.0.0.1:8080/. The page shows the installation state (datadir present, free disk),
the node (client version, chain id, head block and its age, sync state, peers) and the next
action to take. /api/status returns the same as JSON (version 1). The server only listens on
loopback unless --listen says otherwise, sends only the read-only RPC methods listed in READ_ONLY
to the node, has no write endpoint, and holds no key, password or token. It is a separate,
unprivileged process; stopping it does not affect the node.
"""
import argparse
import http.server
import json
import os
import shutil
import time
import urllib.request

READ_ONLY = ("web3_clientVersion", "eth_chainId", "eth_blockNumber", "eth_syncing",
             "net_peerCount", "eth_getBlockByNumber")

PAGE = """<!doctype html><meta charset=utf-8><title>xone overview</title>
<style>body{font:15px sans-serif;margin:2em;max-width:44em}td{padding:.2em 1em .2em 0}
.bad{color:#b00}.good{color:#070}</style><h1>xone overview</h1>
<table id=t></table><h2>Next action</h2><p id=n></p><p><small>Read-only; refreshes every 5 s.
JSON: <a href=/api/status>/api/status</a></small></p><script>
async function r(){let s=await (await fetch('/api/status')).json(),t=document.getElementById('t');
t.replaceChildren();for(let[k,v]of Object.entries(s.rows)){let tr=t.insertRow();
tr.insertCell().textContent=k;tr.insertCell().textContent=v}
let n=document.getElementById('n');n.textContent=s.next;n.className=s.ok?'good':'bad'}
r();setInterval(r,5000)</script>"""


def rpc(url, method, params=None):
    if method not in READ_ONLY:
        raise ValueError(f"{method} is not a read-only method")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
    req = urllib.request.Request(url, body.encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=3) as resp:
        out = json.load(resp)
    if "error" in out:
        raise RuntimeError(out["error"].get("message", "rpc error"))
    return out["result"]


def status(args):
    rows, ok, nxt = {}, True, "Nothing to do: the node is running and in sync."
    if args.datadir:
        if os.path.isdir(args.datadir):
            free = shutil.disk_usage(args.datadir).free
            rows["datadir"] = f"{args.datadir} ({free / 2**30:.1f} GiB free)"
            if free < 20 * 2**30:
                ok, nxt = False, f"Free disk below 20 GiB on {args.datadir}: add space or prune."
        else:
            rows["datadir"] = f"{args.datadir} (missing)"
            ok, nxt = False, f"Datadir {args.datadir} does not exist: run the install steps (docs/ops/first-node.md)."
    try:
        rows["client"] = rpc(args.rpc, "web3_clientVersion")
        rows["chain id"] = str(int(rpc(args.rpc, "eth_chainId"), 16))
        head = rpc(args.rpc, "eth_getBlockByNumber", ["latest", False])
        age = int(time.time()) - int(head["timestamp"], 16)
        rows["head block"] = f"{int(head['number'], 16)} ({age} s old)"
        sync = rpc(args.rpc, "eth_syncing")
        if sync is not False and int(sync["currentBlock"], 16) >= int(sync["highestBlock"], 16):
            sync = False
        rows["sync"] = "in sync" if sync is False else f"syncing {int(sync['currentBlock'], 16)}/{int(sync['highestBlock'], 16)}"
        peers = int(rpc(args.rpc, "net_peerCount"), 16)
        rows["peers"] = str(peers)
        if ok and peers == 0:
            ok, nxt = False, "No peers: check the P2P port is reachable and the bootnodes (docs/ops/troubleshooting.md)."
        elif ok and sync is not False:
            ok, nxt = False, "Syncing: wait; the head block moves as the node catches up."
    except Exception as e:  # noqa: BLE001 - shown to the operator, the page stays up
        rows["node"] = f"unreachable at {args.rpc}: {e}"
        if ok:
            nxt = "Start the node (systemctl start xone@NAME) or pass --rpc with its HTTP endpoint."
    return {"version": 1, "ok": ok, "rows": rows, "next": nxt}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--rpc", default="http://127.0.0.1:8545")
    p.add_argument("--datadir")
    p.add_argument("--listen", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    args = p.parse_args()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/status":
                body, ctype = json.dumps(status(args)).encode(), "application/json"
            elif self.path in ("/", "/index.html"):
                body, ctype = PAGE.encode(), "text/html; charset=utf-8"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer((args.listen, args.port), H)
    print(f"xone-dashboard: http://{args.listen}:{srv.server_address[1]}/ (node {args.rpc})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
