"""ops/ethereum/validator_collect.py against a loopback fake beacon node and EL."""
import importlib.util
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("vc", ROOT / "ops/ethereum/validator_collect.py")
vc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vc)

H_A = "0x" + "aa" * 32
H_B = "0x" + "bb" * 32


def serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def fake(routes):
    """routes: (method, path) -> JSON body, or None for a 404. Paths not listed are 404."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _serve(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            obj = routes.get((method, self.path))
            if obj is None:
                self._send(404, {"code": 404, "message": "not found"})
            else:
                self._send(200, obj)

        def do_GET(self):
            self._serve("GET")

        def do_POST(self):
            self._serve("POST")
    return serve(H)


def beacon_head(number, block_hash, slot=1000):
    return {("GET", "/eth/v2/beacon/blocks/head"): {
        "version": "deneb", "execution_optimistic": False, "finalized": False,
        "data": {"message": {"slot": str(slot), "proposer_index": "1", "body": {
            "execution_payload": {"block_number": str(number), "block_hash": block_hash}}},
            "signature": "0x00"}}}


def el(number, block_hash):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            body = json.dumps({"jsonrpc": "2.0", "id": 1,
                               "result": {"number": hex(number), "hash": block_hash}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return serve(H)


class HeadLag(unittest.TestCase):
    def sample(self, cl_num, cl_hash, el_num, el_hash, slot=1000):
        b, burl = fake(beacon_head(cl_num, cl_hash, slot))
        e, eurl = el(el_num, el_hash)
        self.addCleanup(b.shutdown)
        self.addCleanup(b.server_close)
        self.addCleanup(e.shutdown)
        self.addCleanup(e.server_close)
        return vc.sample_head_lag(burl, eurl)

    def test_agree(self):
        r = self.sample(500, H_A, 500, H_A)
        self.assertEqual((r["lag_blocks"], r["hash_agree"]), (0, "true"))

    def test_el_behind(self):
        r = self.sample(503, H_A, 500, H_B)
        self.assertEqual((r["cl_block_number"], r["el_block_number"], r["lag_blocks"]), (503, 500, 3))
        self.assertEqual(r["hash_agree"], "false")

    def test_hash_mismatch_same_number(self):
        r = self.sample(500, H_A, 500, H_B)
        self.assertEqual((r["lag_blocks"], r["hash_agree"]), (0, "false"))

    def test_lag_ignores_slot(self):
        # slot far above both block numbers: lag must still come from block numbers
        r = self.sample(500, H_A, 500, H_A, slot=9_000_000)
        self.assertEqual(r["lag_blocks"], 0)

    def test_run_writes_tsv_and_interval_is_injectable(self):
        b, burl = fake(beacon_head(500, H_A))
        e, eurl = el(500, H_A)
        self.addCleanup(b.shutdown)
        self.addCleanup(b.server_close)
        self.addCleanup(e.shutdown)
        self.addCleanup(e.server_close)
        out, slept = io.StringIO(), []
        vc.run_head_lag(burl, eurl, out, interval=0.5, count=2, clock=lambda: 1.0, sleep=slept.append,
                          mono=lambda: 0.0)
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0].split("\t"), list(vc.LAG_HEADER))
        self.assertEqual(len(lines), 3)
        self.assertEqual(slept, [0.5])

    def test_default_interval_is_one_slot(self):
        import inspect
        self.assertEqual(inspect.signature(vc.run_head_lag).parameters["interval"].default, 12.0)

    def test_period_not_stretched_by_request_time(self):
        b, burl = fake(beacon_head(500, H_A))
        e, eurl = el(500, H_A)
        self.addCleanup(b.shutdown)
        self.addCleanup(b.server_close)
        self.addCleanup(e.shutdown)
        self.addCleanup(e.server_close)
        ticks = iter([0.0, 4.0, 4.0, 4.0])  # start, then 4 s spent in the first sample
        slept = []
        vc.run_head_lag(burl, eurl, io.StringIO(), interval=12.0, count=2, clock=lambda: 1.0,
                        sleep=slept.append, mono=lambda: next(ticks))
        self.assertEqual(slept, [8.0])

    def test_transport_error_is_a_row(self):
        out = io.StringIO()
        vc.run_head_lag("http://127.0.0.1:1", "http://127.0.0.1:1", out, count=1, clock=lambda: 1.0)
        self.assertEqual(len(out.getvalue().splitlines()), 2)
        self.assertNotEqual(out.getvalue().splitlines()[1].split("\t")[-1], "")


class Duties(unittest.TestCase):
    def routes(self, target_by_index, produced):
        att = [{"pubkey": "0x01", "validator_index": str(i), "committee_index": "0",
                "committee_length": "128", "committees_at_slot": "1",
                "validator_committee_index": "0", "slot": str(200 + i)} for i in (1, 2)]
        r = {
            ("POST", "/eth/v1/validator/duties/attester/5"): {
                "dependent_root": "0x00", "execution_optimistic": False, "data": att},
            ("GET", "/eth/v1/validator/duties/proposer/5"): {
                "dependent_root": "0x00", "execution_optimistic": False, "data": [
                    {"pubkey": "0x01", "validator_index": "1", "slot": "203"},
                    {"pubkey": "0x02", "validator_index": "9", "slot": "204"}]},
            ("POST", "/eth/v1/beacon/rewards/attestations/5"): {
                "execution_optimistic": False, "finalized": True, "data": {
                    "ideal_rewards": [],
                    "total_rewards": [{"validator_index": str(i), "head": "0", "target": t,
                                       "source": "0", "inactivity": "0"}
                                      for i, t in target_by_index.items()]}},
        }
        if produced:
            r[("GET", "/eth/v2/beacon/blocks/203")] = {
                "version": "deneb", "execution_optimistic": False, "finalized": True,
                "data": {"message": {"slot": "203", "proposer_index": "1", "body": {}},
                         "signature": "0x00"}}
        return r

    def collect(self, routes):
        srv, url = fake(routes)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)
        return vc.collect_duties(url, 5, [1, 2])

    def test_unavailable_epoch_endpoints(self):
        cases = (
            ("POST", "/eth/v1/validator/duties/attester/5", "attester_duties_unavailable"),
            ("GET", "/eth/v1/validator/duties/proposer/5", "proposer_duties_unavailable"),
            ("POST", "/eth/v1/beacon/rewards/attestations/5", "attestation_rewards_unavailable"),
        )
        for method, path, outcome in cases:
            with self.subTest(endpoint=path):
                routes = self.routes({1: "2000", 2: "2000"}, produced=True)
                routes[(method, path)] = None
                self.assertEqual(self.collect(routes), [("", "error", outcome)])

    def test_all_duties_met(self):
        rows = self.collect(self.routes({1: "2000", 2: "2000"}, produced=True))
        self.assertEqual(rows, [(201, "attester", "attested"), (202, "attester", "attested"),
                                (203, "proposer", "proposed")])

    def test_target_miss_is_not_missed(self):
        r = self.routes({1: "2000", 2: "-2000"}, produced=True)
        r[("POST", "/eth/v1/beacon/rewards/attestations/5")]["data"]["total_rewards"][1]["source"] = "4000"
        self.assertEqual(self.collect(r)[1], (202, "attester", "target_miss"))

    def test_missed_duty(self):
        rows = self.collect(self.routes({1: "2000", 2: "-2000"}, produced=False))
        self.assertEqual(rows, [(201, "attester", "attested"), (202, "attester", "missed"),
                                (203, "proposer", "missed")])


if __name__ == "__main__":
    unittest.main()
