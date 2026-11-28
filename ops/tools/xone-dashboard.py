#!/usr/bin/env python3
"""Optional local read-only onboarding page (#731). Standard library only.

  xone-dashboard.py --instance NAME [--rpc http://127.0.0.1:8545] [--datadir DIR] [--port 8780]

Serves one page and one JSON view on 127.0.0.1 only (a non-loopback --bind is refused). It makes read-only RPC calls
(eth_chainId, eth_blockNumber, eth_syncing) and shows free disk of --datadir. It has no POST route, no key, no signing
control and no node command. A reading older than 60 s, or an unreachable node, is shown as STALE or DOWN, never green.
"""
import html, http.server, json, shutil, sys, threading, time, urllib.request

STALE_S = 60
NAMES = {50: "XDC mainnet", 51: "Apothem", 2040: "net2040"}


def rpc(url, m):
    rq = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": []}).encode(), {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(rq, timeout=4)).get("result")


def poll(url, datadir=None):
    try:
        cid = int(rpc(url, "eth_chainId"), 16); head = int(rpc(url, "eth_blockNumber"), 16); sy = rpc(url, "eth_syncing")
        s = {"state": "syncing" if sy else "synced", "chain_id": cid, "network": NAMES.get(cid, "unknown"), "head": head}
    except Exception as e:
        s = {"state": "DOWN", "error": type(e).__name__}
    if datadir:
        try:
            s["free_gib"] = round(shutil.disk_usage(datadir).free / 2**30, 1)
        except OSError:
            pass
    s["at"] = time.time()
    return s


def view(s, instance, now=None):
    now = now or time.time()
    age = now - s["at"]
    state = "STALE" if s["state"] != "DOWN" and age > STALE_S else s["state"]
    nxt = {"synced": "nothing to do", "syncing": "wait; this page does not start or stop anything", "DOWN": "check `systemctl status xone@%s`" % instance,
           "STALE": "the reading is old; the poller may be stuck"}[state]
    return {"instance": instance, "state": state, "age_s": round(age), "next": nxt, **{k: v for k, v in s.items() if k not in ("at", "state")}}


def page(v):
    rows = "".join(f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(x))}</td></tr>" for k, x in v.items())
    return f"<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=15><title>xone {html.escape(v['instance'])}</title><h1>xone instance {html.escape(v['instance'])}: {html.escape(v['state'])}</h1><table>{rows}</table>".encode()


def main(argv):
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--")}
    if "instance" not in o:
        print(__doc__); return 2
    if o.get("bind", "127.0.0.1") not in ("127.0.0.1", "::1", "localhost"):
        print("xone-dashboard: only loopback is allowed", file=sys.stderr); return 1
    st = {"s": {"state": "DOWN", "at": 0}}

    def loop():
        while True:
            st["s"] = poll(o.get("rpc", "http://127.0.0.1:8545"), o.get("datadir")); time.sleep(10)
    threading.Thread(target=loop, daemon=True).start()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            v = view(st["s"], o["instance"])
            body, ct = (json.dumps(v).encode(), "application/json") if self.path == "/json" else (page(v), "text/html")
            self.send_response(200 if self.path in ("/", "/json") else 404); self.send_header("content-type", ct); self.end_headers()
            self.wfile.write(body if self.path in ("/", "/json") else b"")

        def log_message(self, *a):
            pass
    http.server.ThreadingHTTPServer(("127.0.0.1", int(o.get("port", 8780))), H).serve_forever()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
