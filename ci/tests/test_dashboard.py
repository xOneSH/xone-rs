"""#731: ops/xone-dashboard.py reports node state and only sends read-only RPC methods."""
import importlib.util
import json
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dash", ROOT / "ops" / "xone-dashboard.py")
dash = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dash)


class Args:
    def __init__(self, rpc, datadir=None):
        self.rpc, self.datadir = rpc, datadir


class FakeNode(BaseHTTPRequestHandler):
    peers = "0x3"
    seen = []

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeNode.seen.append(req["method"])
        res = {"web3_clientVersion": "xone/test", "eth_chainId": "0x33",
               "eth_syncing": False, "net_peerCount": FakeNode.peers,
               "eth_getBlockByNumber": {"number": "0xa", "timestamp": "0x0"}}[req["method"]]
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class DashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), FakeNode)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_healthy_node(self):
        FakeNode.peers = "0x3"
        with tempfile.TemporaryDirectory() as d:
            s = dash.status(Args(self.url, d))
        self.assertEqual(s["version"], 1)
        self.assertEqual(s["rows"]["chain id"], "51")
        self.assertEqual(s["rows"]["sync"], "in sync")
        self.assertTrue(set(FakeNode.seen) <= set(dash.READ_ONLY))

    def test_no_peers_is_the_next_action(self):
        FakeNode.peers = "0x0"
        s = dash.status(Args(self.url))
        self.assertFalse(s["ok"])
        self.assertIn("No peers", s["next"])

    def test_missing_datadir_and_down_node(self):
        s = dash.status(Args("http://127.0.0.1:1", "/nonexistent/xone"))
        self.assertFalse(s["ok"])
        self.assertIn("does not exist", s["next"])
        self.assertIn("unreachable", s["rows"]["node"])

    def test_write_method_refused(self):
        with self.assertRaises(ValueError):
            dash.rpc(self.url, "eth_sendRawTransaction")


if __name__ == "__main__":
    unittest.main()
