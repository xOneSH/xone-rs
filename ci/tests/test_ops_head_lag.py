"""ops/bench/measure-head-lag.sh can report a leading peer (#1224)."""
import importlib.util
import itertools
import json
import os
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("mhl", ROOT / "ops/bench/measure_head_lag.py")
mhl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mhl)


def serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def block_handler(getter):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n, h = getter()
            body = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"number": hex(n), "hash": h},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    return H


class HeadLag(unittest.TestCase):
    def test_first_peer_at_or_past(self):
        self.assertIsNone(mhl.first_peer_at_or_past({10: 1.0}, 11))
        self.assertEqual(mhl.first_peer_at_or_past({11: 2.0, 12: 3.0}, 11), 2.0)
        self.assertEqual(mhl.first_peer_at_or_past({12: 3.0}, 11), 3.0)

    def test_leading_peer_dt_is_negative(self):
        local, _ = serve(block_handler(lambda: (10, "0xabc")))
        peer, _ = serve(block_handler(lambda: (11, "0xdef")))
        try:
            loc_url = f"http://127.0.0.1:{local.server_address[1]}"
            peer_url = f"http://127.0.0.1:{peer.server_address[1]}"
            # Deterministic timestamps avoid sub-millisecond rounding to -0.0 on fast hosts.
            clock = itertools.count(100.0, 0.1).__next__
            rows = list(
                mhl.sample(
                    loc_url,
                    peer_url,
                    1,
                    clock=clock,
                    sleep=lambda _: None,
                    wait_peer=1.0,
                    window=5.0,
                )
            )
        finally:
            local.shutdown()
            peer.shutdown()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["local_block"], 10)
        self.assertEqual(rows[0]["peer_block"], 11)
        self.assertLess(float(rows[0]["dt_peer_minus_local_s"]), 0.0)

    def test_lagging_peer_dt_is_positive(self):
        state = {"peer": 10, "hits": 0}

        def peer_head():
            state["hits"] += 1
            if state["hits"] >= 3:
                state["peer"] = 11
            return state["peer"], "0xdef"

        local, _ = serve(block_handler(lambda: (11, "0xabc")))
        peer, _ = serve(block_handler(peer_head))
        try:
            loc_url = f"http://127.0.0.1:{local.server_address[1]}"
            peer_url = f"http://127.0.0.1:{peer.server_address[1]}"
            rows = list(mhl.sample(loc_url, peer_url, 1, wait_peer=2.0, window=5.0))
        finally:
            local.shutdown()
            peer.shutdown()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["local_block"], 11)
        self.assertGreater(float(rows[0]["dt_peer_minus_local_s"]), 0.0)

    def test_script_wrapper_runs(self):
        srv, url = serve(block_handler(lambda: (7, "0x1")))
        try:
            r = subprocess.run(
                [str(ROOT / "ops/bench/measure-head-lag.sh")],
                capture_output=True,
                text=True,
                env={**os.environ, "XONE_RPC": url, "XONE_PEER_RPC": "", "XONE_SAMPLES": "1"},
            )
        finally:
            srv.shutdown()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("| 1 | 7 |", r.stdout)


if __name__ == "__main__":
    unittest.main()
