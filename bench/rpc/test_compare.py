"""Check: python3 -I bench/rpc/test_compare.py"""
import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare, gen

BLOCKS = {
    1: {"transactions": [
        {"hash": "0xaa", "from": "0xF1", "to": "0xc1", "input": "0x1234"},
        {"hash": "0xbb", "from": "0xf2", "to": None, "input": "0x60"},
    ]},
    2: {"transactions": [{"hash": "0xcc", "from": "0xf1", "to": "0xc2", "input": "0x"}]},
    3: {"transactions": []},
}


def serve(result_for):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = {"jsonrpc": "2.0", "id": req["id"]}
            r = result_for(req["method"], req["params"])
            out.update({"error": {"code": r[1], "message": "x"}} if r[0] == "error" else {"result": r[1]})
            b = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass

    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_port}"


def stop(s):
    s.shutdown()
    s.server_close()


def node(case="lower"):
    def f(m, p):
        if m == "eth_getBlockByNumber":
            return ("ok", {"hash": "0xAB" if case == "upper" else "0xab"})
        if m == "eth_call":
            return ("ok", "0x01" if case != "diff" else "0x02")
        if m == "debug_traceTransaction":
            return ("error", -32601)
        return ("ok", "0x1")
    return f


class Gen(unittest.TestCase):
    def test_window_gives_a_fixed_ordered_set(self):
        a = gen.build(BLOCKS.get, 1, 3, logs_span=2, max_calls=5, max_traces=1)
        self.assertEqual(a, gen.build(BLOCKS.get, 1, 3, logs_span=2, max_calls=5, max_traces=1))
        kinds = [m for m, _ in a]
        self.assertEqual(kinds.count("eth_getBlockByNumber"), 3)
        self.assertEqual(kinds.count("eth_getTransactionReceipt"), 3)
        self.assertEqual(kinds.count("eth_call"), 1)  # only the call with a target and input
        self.assertEqual(kinds.count("eth_getLogs"), 2)  # spans 1-2 and 3-3
        self.assertEqual(kinds.count("debug_traceTransaction"), 1)
        self.assertIn(("eth_getBalance", ["0xf1", "0x1"]), a)
        self.assertEqual(sum(1 for m, _ in a if m == "eth_getBalance"), 2)  # senders, lower-cased, de-duplicated
        self.assertEqual(kinds, sorted(kinds, key=gen_order))
        self.assertIn(("eth_getLogs", [{"fromBlock": "0x1", "toBlock": "0x2"}]), a)

    def test_bad_window_and_missing_block(self):
        with self.assertRaises(ValueError):
            gen.build(BLOCKS.get, 0, 3)
        with self.assertRaises(SystemExit):
            gen.build(BLOCKS.get, 1, 9)


def gen_order(m):
    return ["eth_getBlockByNumber", "eth_getTransactionReceipt", "eth_call", "eth_getBalance", "eth_getLogs",
            "debug_traceTransaction"].index(m)


class Compare(unittest.TestCase):
    def test_same_ignores_hex_case_only(self):
        self.assertTrue(compare.same({"a": ["0xAB", 1]}, {"a": ["0xab", 1]}))
        self.assertFalse(compare.same({"a": "x"}, {"a": "X"}))
        self.assertFalse(compare.same({"a": 1}, {"a": 1, "b": 2}))
        self.assertFalse(compare.same(1, True))

    def test_parity_finds_the_method_that_differs(self):
        sa, ua = serve(node("lower")); sb, ub = serve(node("diff"))
        self.addCleanup(stop, sa); self.addCleanup(stop, sb)
        reqs = [("eth_getBlockByNumber", ["0x1", True]), ("eth_call", [{}, "0x1"]), ("eth_call", [{}, "0x1"]),
                ("debug_traceTransaction", ["0xaa"])]
        par = compare.parity(reqs, ua, ub)
        self.assertEqual(par["eth_getBlockByNumber"]["different"], 0)
        self.assertEqual(par["eth_call"], {"checked": 1, "equal": 0, "both_failed": 0, "different": 1,
                                           "examples": [{"params": [{}, "0x1"], "a": "result", "b": "result"}],
                                           "both_failed_examples": []})
        self.assertEqual(par["eth_getBlockByNumber"]["equal"], 1)
        t = par["debug_traceTransaction"]  # same error code on both: not an answer, not equal
        self.assertEqual((t["checked"], t["equal"], t["both_failed"], t["different"]), (0, 0, 1, 0))

    def test_both_failed_and_one_side_failed(self):
        def err(code):
            return lambda m, p: ("error", code)
        sa, ua = serve(err(-32601)); sb, ub = serve(err(-32000)); sc, uc = serve(node("lower"))
        for s in (sa, sb, sc):
            self.addCleanup(stop, s)
        dead = "http://127.0.0.1:1"
        reqs = [("eth_call", [])]
        for x, y in [(ua, ua), (ua, ub), (dead, dead), (ua, dead)]:  # same code, other code, transport x2, error+transport
            e = compare.parity(reqs, x, y, timeout=2)["eth_call"]
            self.assertEqual((e["checked"], e["equal"], e["both_failed"], e["different"]), (0, 0, 1, 0))
        e = compare.parity(reqs, ua, uc)["eth_call"]  # an error against a result differs
        self.assertEqual((e["checked"], e["equal"], e["both_failed"], e["different"]), (1, 0, 0, 1))
        e = compare.parity(reqs, dead, uc, timeout=2)["eth_call"]
        self.assertEqual((e["checked"], e["both_failed"], e["different"]), (1, 0, 1))

    def test_sustainable_and_regressions(self):
        def run(rate, p99, err):
            m = {"eth_call": {"n": 1, "errors": err, "p50": 1, "p95": p99 / 2, "p99": p99, "max": p99}}
            return {"rate": rate, "a": {"methods": m}, "b": {"methods": m}}
        runs = [run(50, 10, 0), run(100, 20, 0), run(200, 5000, 0), run(400, 10, 3)]
        self.assertEqual(compare.sustainable(runs, "a", 1000), {"eth_call": 100})
        self.assertEqual(compare.sustainable([run(50, 5000, 0)], "a", 1000), {"eth_call": None})
        old = {"runs": [run(100, 20, 0)]}
        self.assertEqual(compare.regressions([run(100, 23, 0)], old, 0.2), [])  # +15 percent
        bad = compare.regressions([run(100, 25, 0)], old, 0.2)  # +25 percent
        self.assertEqual(bad, [{"rate": 100, "method": "eth_call", "p95_before": 10.0, "p95_now": 12.5}])

    def test_end_to_end_exit_codes_and_files(self):
        sa, ua = serve(node("lower")); sb, ub = serve(node("upper"))
        self.addCleanup(stop, sa); self.addCleanup(stop, sb)
        d = tempfile.mkdtemp()
        rq, out, md = (os.path.join(d, n) for n in ("r.jsonl", "o.json", "o.md"))
        with open(rq, "w") as f:
            for m, p in [("eth_getBlockByNumber", ["0x1", True]), ("eth_call", [{}, "0x1"]),
                         ("eth_sendRawTransaction", ["0x00"])]:
                f.write(json.dumps({"method": m, "params": p}) + "\n")
        args = [ua, ub, rq, "--rate", "20,40", "--duration", "0.5", "--out", out, "--md", md]
        self.assertEqual(compare.main(args), 0)  # hex case differs only
        rep = json.load(open(out))
        self.assertEqual(rep["skipped_state_changing"], 1)
        self.assertEqual([r["rate"] for r in rep["runs"]], [20.0, 40.0])
        self.assertEqual(rep["runs"][0]["a"]["methods"]["eth_call"]["errors"], 0)
        self.assertIn("| 20 | eth_call |", open(md).read())
        self.assertEqual(compare.main(args + ["--baseline", out, "--threshold", "1000"]), 0)
        sc, uc = serve(node("diff"))
        self.addCleanup(stop, sc)
        self.assertEqual(compare.main([ua, uc] + args[2:]), 1)  # eth_call results differ


if __name__ == "__main__":
    unittest.main()
