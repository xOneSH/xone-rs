"""conformance/hegota-devnet-1/follow.py: the 1-hour follow receipt of the devnet-1 run, against fake EL, public and CL servers."""
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "conformance/hegota-devnet-1/follow.py"
GENESIS = "0x5007c225d6a8656c8d3e01ec3cfa9823490b8df1f5e3835999162d7bfc48a758"


def load():
    spec = importlib.util.spec_from_file_location("follow", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Chain:
    """A chain that grows one block per head read; hash(n) can be overridden per node."""

    def __init__(self, head=100, genesis=GENESIS, salt=""):
        self.head, self.genesis, self.salt = head, genesis, salt

    def hash(self, n):
        return self.genesis if n == 0 else "0x%064x" % (n * 7 + (1 if self.salt else 0))


def serve(chain, cl_syncing=False):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, obj):
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.reply({"data": {"is_syncing": cl_syncing, "el_offline": False, "head_slot": "1"}})

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["content-length"])))
            m, p = req["method"], req["params"]
            if m == "web3_clientVersion":
                r = "xone/v0.0.0-test"
            elif m == "net_peerCount":
                r = "0xf"
            elif m == "eth_blockNumber":
                r = hex(chain.head)
            elif m == "eth_getBlockByNumber":
                n = chain.head if p[0] == "latest" else int(p[0], 16)
                r = {"number": hex(n), "hash": chain.hash(n)}
            else:
                return self.reply({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": m}})
            self.reply({"jsonrpc": "2.0", "id": 1, "result": r})

    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_address[1]}"


class FollowTest(unittest.TestCase):
    def setUp(self):
        self.f = load()
        self.tmp = tempfile.TemporaryDirectory()
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
        self.tmp.cleanup()

    def run_follow(self, el, public, cl_syncing=False, expect_genesis=GENESIS, extra=()):
        servers = [serve(el), serve(public), serve(Chain(), cl_syncing)]
        self.servers += [s for s, _ in servers]
        receipt = os.path.join(self.tmp.name, "receipt.md")
        code = self.f.main(["--el", servers[0][1], "--public", servers[1][1], "--cl", servers[2][1],
                            "--genesis-hash", expect_genesis, "--duration", "0.3", "--interval", "0.1",
                            "--receipt", receipt, *extra])
        return code, Path(receipt).read_text()

    def test_a_node_at_head_with_the_same_hashes_passes(self):
        code, text = self.run_follow(Chain(), Chain())
        self.assertEqual(code, 0, text)
        self.assertIn("follow receipt: PASS", text)
        self.assertIn("xone/v0.0.0-test", text)
        self.assertIn("| peers min / max | 15 / 15 |", text)

    def test_a_different_hash_at_the_same_height_fails(self):
        code, text = self.run_follow(Chain(), Chain(salt="fork"))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", text)
        self.assertIn("!= public", text)

    def test_a_node_behind_never_reaches_head_and_fails(self):
        code, text = self.run_follow(Chain(head=10), Chain(head=1000), extra=("--sync-timeout", "0.3"))
        self.assertEqual(code, 1)
        self.assertIn("never reached the public head", text)

    def test_another_genesis_fails(self):
        code, text = self.run_follow(Chain(), Chain(), expect_genesis="0x" + "00" * 32)
        self.assertEqual(code, 1)
        self.assertIn("block 0 is not the published genesis", text)

    def test_a_syncing_cl_fails(self):
        code, text = self.run_follow(Chain(), Chain(), cl_syncing=True)
        self.assertEqual(code, 1)
        self.assertIn("CL not synced", text)

    def test_bad_block_log_lines_and_invalid_evidence_fail(self):
        datadir = Path(self.tmp.name) / "el"
        (datadir / "invalid").mkdir(parents=True)
        log = datadir / "xone.log"
        log.write_text("old line: invalid block 5 before the run is not counted\n")
        el = Chain()
        orig = el.hash
        calls = []

        def hash_and_break(n):
            # the node logs a bad block and writes evidence while it runs (after the start-up reads)
            calls.append(n)
            if len(calls) == 3:
                (datadir / "invalid" / "7-deadbeef").mkdir()
                with open(log, "a") as f:
                    f.write("WARN invalid block 7: state root mismatch\n")
            return orig(n)

        el.hash = hash_and_break
        code, text = self.run_follow(el, Chain(), extra=("--datadir", str(datadir), "--log", str(log)))
        self.assertEqual(code, 1, text)
        self.assertIn("invalid-block evidence: 0 -> 1 entries", text)
        self.assertIn("1 bad-block log lines", text)

    def test_an_unreachable_el_exits_2(self):
        receipt = os.path.join(self.tmp.name, "r.md")
        self.assertEqual(self.f.main(["--el", "http://127.0.0.1:9", "--public", "http://127.0.0.1:9",
                                      "--genesis-hash", GENESIS, "--receipt", receipt]), 2)
        self.assertFalse(os.path.exists(receipt))


if __name__ == "__main__":
    unittest.main()
