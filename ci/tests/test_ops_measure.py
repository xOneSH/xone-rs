"""ops/bench/measure-node.sh against a stub RPC server, a fake /proc and a fixture log (#259, #200)."""
import importlib.util
import json
import os
import platform
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("mn", ROOT / "ops/bench/measure_node.py")
mn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mn)

SLOW = {"level": "warn", "msg": "Slow block", "block": {"number": 5, "hash": "0x1", "gas_used": 21000, "tx_count": 1},
        "timing": {"verify_ms": 1.0, "senders_ms": 0.5, "execution_ms": 4.0, "commit_ms": 2.0, "history_ms": 0.1, "total_ms": 8.0}}


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        res = {"eth_blockNumber": "0x10", "web3_clientVersion": "xone/stub"}.get(req["method"], "0x1")
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Measure(unittest.TestCase):
    def setUp(self):
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        (t / "data").mkdir()
        (t / "data/file").write_bytes(b"x" * 1234)
        (t / "proc/77").mkdir(parents=True)
        (t / "proc/77/io").write_text("rchar: 10\nwchar: 20\nread_bytes: 30\nwrite_bytes: 40\n")
        (t / "proc/77/status").write_text("VmRSS:\t 2048 kB\nRssAnon:\t 1024 kB\nRssFile:\t 1024 kB\nVmHWM:\t 4096 kB\n")
        # one line from before the window: must not be counted
        (t / "node.log").write_text("2026-11-15 " + json.dumps(SLOW) + "\n")
        self.t = t

    def tearDown(self):
        self.srv.shutdown()
        self.tmp.cleanup()

    def test_script_writes_json_and_markdown_and_skips_old_log_lines(self):
        out = self.t / "out"
        r = subprocess.run(
            [str(ROOT / "ops/bench/measure-node.sh"), str(self.t / "data"), self.url, "0", "--pid", "77", "--log", str(self.t / "node.log"),
             "--out", str(out), "--samples", "3", "--proc-root", str(self.t / "proc")],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        js = sorted(out.glob("measure-*.json"))
        md = sorted(out.glob("measure-*.md"))
        self.assertEqual((len(js), len(md)), (1, 1))
        d = json.loads(js[0].read_text())
        self.assertEqual(d["client_version"], "xone/stub")
        # a posted file gives away no host name, no datadir path and no RPC address
        self.assertNotIn("node", d["host"])
        text_all = js[0].read_text() + md[0].read_text()
        for secret in (platform.node(), str(self.t / "data"), self.url):
            if secret:
                self.assertNotIn(secret, text_all)
        self.assertEqual(d["head_before"], 16)
        self.assertEqual(d["before"]["rpc_ms"]["blockNumber"]["n"], 3)
        self.assertEqual(d["before"]["rpc_ms"]["blockNumber"]["errors"], 0)
        self.assertEqual(d["before"]["proc"]["rss_bytes"]["vm_rss"], 2048 * 1024)
        self.assertEqual(d["io_delta"]["write_bytes"], 0)
        self.assertEqual(d["before"]["datadir_bytes"], 1234)
        self.assertEqual(d["import"]["blocks_logged"], 0)
        text = md[0].read_text()
        for needle in ("## RPC latency", "getBlockReceipts", "## Process", "## Block import"):
            self.assertIn(needle, text)

    def test_only_lines_after_the_offset_are_import_time(self):
        log = self.t / "node.log"
        offset = log.stat().st_size
        with open(log, "a") as f:
            for ms in (10.0, 20.0, 30.0):
                row = json.loads(json.dumps(SLOW))
                row["timing"]["total_ms"] = ms
                f.write("warn " + json.dumps(row) + "\nnot json {broken\n")
        s = mn.slow_blocks(str(log), offset)
        self.assertEqual(s["blocks_logged"], 3)
        self.assertEqual(s["total_ms"]["p50"], 20.0)
        self.assertEqual(s["total_ms"]["max"], 30.0)
        self.assertEqual(s["tx_total"], 3)

    def test_with_host_adds_the_host_name_only(self):
        out = self.t / "out3"
        r = subprocess.run([str(ROOT / "ops/bench/measure-node.sh"), str(self.t / "data"), self.url, "0", "--out", str(out), "--samples", "1", "--with-host"],
                           capture_output=True, text=True, env={**os.environ, "XONE_PID": "", "XONE_LOG": ""})
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(next(out.glob("*.json")).read_text())
        self.assertEqual(d["host"]["node"], platform.node())
        self.assertNotIn(str(self.t / "data"), json.dumps(d))

    def test_no_pid_or_log_is_reported_not_guessed(self):
        out = self.t / "out2"
        r = subprocess.run([str(ROOT / "ops/bench/measure-node.sh"), str(self.t / "data"), self.url, "0", "--out", str(out), "--samples", "1"],
                           capture_output=True, text=True, env={**os.environ, "XONE_PID": "", "XONE_LOG": ""})
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(next(out.glob("*.json")).read_text())
        self.assertIn("skipped", d["before"]["proc"])
        self.assertIn("skipped", d["import"])

    def test_failed_calls_are_omitted_from_percentiles(self):
        # mix of successes and JSON-RPC errors; only successes enter p50/max
        class Mixed(BaseHTTPRequestHandler):
            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if req["method"] == "eth_gasPrice":
                    body = json.dumps({"jsonrpc": "2.0", "id": req["id"],
                                       "error": {"code": -32000, "message": "node busy"}}).encode()
                else:
                    body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": "0x1"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Mixed)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            out = mn.latencies(url, 3)
        finally:
            srv.shutdown()
        ok = out["blockNumber"]
        self.assertEqual((ok["n"], ok["errors"], ok["error_reasons"]), (3, 0, {}))
        self.assertIsNotNone(ok["p50"])
        bad = out["gasPrice"]
        self.assertEqual(bad["n"], 0)
        self.assertEqual(bad["errors"], 3)
        self.assertTrue(all(v is None for v in (bad["p50"], bad["p95"], bad["p99"], bad["max"])))
        self.assertEqual(bad["error_reasons"], {"-32000: node busy": 3})

    def test_bad_arguments_exit_nonzero(self):
        r = subprocess.run([str(ROOT / "ops/bench/measure-node.sh"), str(self.t / "no-such-dir"), self.url, "1"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        r = subprocess.run([str(ROOT / "ops/bench/measure-node.sh"), "x"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
