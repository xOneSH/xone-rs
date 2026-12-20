"""ops/tools/xone-public-rpc-check.py against a fake gateway: one path per chain id."""
import importlib.util
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "ops/tools/xone-public-rpc-check.py"


def load():
    spec = importlib.util.spec_from_file_location("rpccheck", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# path -> (chain id answered, block age in seconds, client version); a missing path is a 404
GATEWAY = {
    "/50": (50, 1, "xone/v0.2.19-stable/linux-amd64"),
    "/51": (51, 2, "xone/v0.2.9/linux-amd64"),
    "/5060": (5060, 3, "xone/v0.2.21/linux-amd64"),
    "/5052": (5053, 1, "xone/v0.2.21"),  # pool pointed at the wrong chain
    "/5054": (5054, 400, "xone/v0.2.21"),  # stalled
    "/5055": (5055, 1, "Geth/v1.14.0"),  # not an xOne node
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        if self.path not in GATEWAY:
            self.send_response(404)
            self.end_headers()
            return
        chain, age, client = GATEWAY[self.path]
        m = json.loads(self.rfile.read(int(self.headers["content-length"])))["method"]
        r = {"eth_chainId": hex(chain), "eth_blockNumber": hex(1234), "web3_clientVersion": client,
             "eth_getBlockByNumber": {"number": hex(1234), "timestamp": hex(int(time.time()) - age)}}[m]
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": r}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class PublicRpcCheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.m = load()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_chain_lists(self):
        self.assertEqual(self.m.chain_list("50,51,5051-5053"), [50, 51, 5051, 5052, 5053])
        with self.assertRaises(ValueError):
            self.m.chain_list("5060-5051")

    def test_served_chains_at_head_pass_and_an_unserved_chain_passes(self):
        self.assertEqual(self.m.main(["--base", self.base, "--chains", "50,51,5060", "--expect-unserved", "5061"]), 0)

    def test_wrong_chain_stale_head_foreign_client_and_404_fail(self):
        rows = {c: self.m.check(self.base, c, 30, 5) for c in (5052, 5054, 5055, 5056)}
        self.assertIn("eth_chainId 5053 != 5052", rows[5052]["problems"])
        self.assertTrue(any("s old" in p for p in rows[5054]["problems"]))
        self.assertTrue(any("not xOne" in p for p in rows[5055]["problems"]))
        self.assertIn("error", rows[5056])
        self.assertEqual(self.m.main(["--base", self.base, "--chains", "50,5052", "--expect-unserved", ""]), 1)

    def test_an_unserved_chain_that_answers_its_own_id_fails(self):
        self.assertEqual(self.m.main(["--base", self.base, "--chains", "", "--expect-unserved", "5060"]), 1)

    def test_a_bad_range_is_a_usage_error(self):
        self.assertEqual(self.m.main(["--base", self.base, "--chains", "9-1"]), 2)


if __name__ == "__main__":
    unittest.main()
