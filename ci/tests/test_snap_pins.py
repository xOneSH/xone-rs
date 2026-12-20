"""Exercise the snap pin CLI against local JSON-RPC sources."""
from contextlib import contextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
from threading import Thread
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "ops/tools/xone-snap-pins.py"


@contextmanager
def source(digest, chain_id="0x32"):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = request["method"]
            if digest is None:
                self.send_error(503)
                return
            if method == "eth_chainId":
                result = chain_id
            elif method == "XDPoS_getEpochNumbersBetween" and request["params"] == ["0x384", "0x708"]:
                result = [1741, 913, 913]
            elif method == "eth_getBlockByNumber":
                result = {"number": request["params"][0], "hash": "0x" + digest * 64}
            else:
                self.send_error(400)
                return
            content = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


class SnapPinsTest(unittest.TestCase):
    def run_cli(self, *sources):
        with ExitStack() as stack:
            command = [sys.executable, str(SCRIPT)]
            for options in sources:
                command.extend(["--rpc", stack.enter_context(source(*options))])
            return subprocess.run(command + ["900", "1800"], capture_output=True, text=True, timeout=10)

    def test_irregular_heights_are_sorted_and_deduplicated(self):
        result = self.run_cli(("a",), ("a",), ("a",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [f"{n} 0x" + "a" * 64 for n in (913, 1741)])
        self.assertEqual(result.stderr, "")

    def test_one_source_unavailable(self):
        result = self.run_cli(("a",), (None,), ("a",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 2)
        self.assertIn("only two of three sources agree at block 913", result.stderr)

    def test_split_emits_no_pins(self):
        result = self.run_cli(("a",), ("b",), ("c",))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("fewer than two sources agree", result.stderr)

    def test_wrong_chain_is_refused(self):
        result = self.run_cli(("a",), ("a", "0x33"), ("a",))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("every source must serve XDC mainnet", result.stderr)


if __name__ == "__main__":
    unittest.main()
