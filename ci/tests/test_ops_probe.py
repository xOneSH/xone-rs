import http.server
import importlib.util
import os
import tempfile
import threading
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("pr", Path(__file__).resolve().parents[2] / "ops/tools/xone-probe.py")
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(10**6)); self.end_headers()
        try:
            self.wfile.write(b"x" * 10**6)
        except OSError:
            pass

    def log_message(self, *a):
        pass


class Probe(unittest.TestCase):
    def test_storage_removes_scratch_and_leaves_existing_files(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "chain.db").write_text("keep")
            r = pr.storage(d, mb=2, seconds=5)
            self.assertEqual(sorted(os.listdir(d)), ["chain.db"])
            self.assertEqual(Path(d, "chain.db").read_text(), "keep")
            self.assertEqual(r["written_mib"], 2)
            self.assertIn("device", r)
            self.assertIn("limits", r)

    def test_storage_cleanup_on_interrupt(self):
        with tempfile.TemporaryDirectory() as d:
            orig = os.fsync
            os.fsync = lambda fd: (_ for _ in ()).throw(KeyboardInterrupt())
            try:
                with self.assertRaises(KeyboardInterrupt):
                    pr.storage(d, mb=1)
            finally:
                os.fsync = orig
            self.assertEqual(os.listdir(d), [])

    def test_storage_refuses_missing_dir(self):
        with self.assertRaises(ValueError):
            pr.storage("/nonexistent-dir-xyz")

    def test_network_cap_and_unreachable(self):
        s = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            r = pr.network(f"http://127.0.0.1:{s.server_port}/", max_bytes=100_000, timeout=5)
            self.assertEqual(r["state"], "reachable")
            self.assertEqual(r["bytes"], 100_000)
            self.assertIn("peer availability", r["note"])
        finally:
            s.shutdown()
        self.assertEqual(pr.network("http://127.0.0.1:9/", timeout=2)["state"], "unreachable")


if __name__ == "__main__":
    unittest.main()
