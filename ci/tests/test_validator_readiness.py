"""#626: ops/xone-validator-readiness.py verdicts; it only sends read-only RPC methods."""
import argparse
import importlib.util
import json
import os
import pathlib
import stat
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vr", ROOT / "ops" / "xone-validator-readiness.py")
vr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vr)
ADDR = "0x" + "ab" * 20
GEN = "0x" + "11" * 32
READ_ONLY = {"eth_getBlockByNumber", "eth_syncing", "eth_mining", "XDPoS_getMasternodesByNumber"}


class Node(BaseHTTPRequestHandler):
    members = [ADDR]
    seen = set()

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        m = req["method"]
        Node.seen.add(m)
        if m == "eth_getBlockByNumber":
            res = {"hash": GEN, "number": "0x10", "timestamp": hex(int(time.time()))}
        else:
            res = {"eth_syncing": False, "eth_mining": False,
                   "XDPoS_getMasternodesByNumber": {"Number": 16, "Masternodes": Node.members}}[m]
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class ReadinessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.xone = os.path.join(cls.tmp.name, "xone")
        with open(cls.xone, "w") as f:  # stub: genesis-hash and a clean `account roles`
            f.write(f'#!/bin/sh\ncase "$1" in genesis-hash) echo {GEN};; account) echo "validator address: {ADDR} (keystore file ok)";; esac\n')
        os.chmod(cls.xone, stat.S_IRWXU)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.tmp.cleanup()

    def run_check(self, network="apothem", etherbase=ADDR):
        a = argparse.Namespace(network=network, rpc=f"http://127.0.0.1:{self.srv.server_address[1]}",
                               datadir=None, etherbase=etherbase, password=None, xone=self.xone, json=True)
        return vr.check(a)

    def test_ready_member(self):
        Node.members = [ADDR]
        r = self.run_check()
        self.assertEqual(r["verdict"], "READY TO REQUEST", r)
        self.assertTrue(Node.seen <= READ_ONLY, Node.seen)

    def test_follower_is_never_a_validator(self):
        self.assertEqual(self.run_check(etherbase=None)["verdict"], "FOLLOWER")

    def test_not_member_is_not_ready(self):
        Node.members = []
        r = self.run_check()
        self.assertEqual((r["verdict"], r["checks"]["member"]["state"]), ("NOT READY", "fail"))

    def test_mainnet_not_qualified(self):
        Node.members = [ADDR]
        self.assertEqual(self.run_check(network="mainnet")["verdict"], "NOT QUALIFIED")


if __name__ == "__main__":
    unittest.main()
