"""The Hive regression gate (conformance/hive/gate.py, #1508) on synthetic libhive results."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("hive_gate", ROOT / "conformance/hive/gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def suite(name, cases):
    return {
        "id": 1,
        "name": name,
        "testCases": {
            str(i): {"name": n, "summaryResult": {"pass": ok}} for i, (n, ok) in enumerate(cases)
        },
    }


class HiveGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)
        (self.logs / "1-rpc.json").write_text(
            json.dumps(suite("rpc-compat", [("eth_chainId", True), ("eth_getProof/a", False)]))
        )
        (self.logs / "hive.json").write_text(json.dumps({"not": "a suite"}))

    def tearDown(self):
        self.tmp.cleanup()

    def expected(self, passed, allow):
        return {"suites": {"rpc-compat": {"passed": passed, "expected": allow}}}

    def test_a_covered_failure_at_baseline_passes(self):
        bad, rows, notes = gate.gate(self.logs, self.expected(1, [{"match": "eth_getProof", "issue": 1}]))
        self.assertEqual(bad, [])
        self.assertIn("| rpc-compat | 2 | 1 | 1 | 1 |", rows)
        self.assertEqual(notes, [])

    def test_new_failures_count_drops_and_missing_suites_fail(self):
        exp = self.expected(2, [])
        exp["suites"]["engine-api"] = {"passed": 0, "expected": []}
        bad, _, _ = gate.gate(self.logs, exp)
        self.assertIn("rpc-compat: passed 1 < baseline 2", bad)
        self.assertIn("rpc-compat: unexpected failure: eth_getProof/a", bad)
        self.assertIn("engine-api: no result", bad)

    def test_update_records_counts_and_stale_entries_are_noted(self):
        exp = self.expected(0, [{"match": "eth_getProof", "issue": 1}, {"match": "gone", "issue": 2}])
        bad, _, notes = gate.gate(self.logs, exp, update=True)
        self.assertEqual(bad, [])
        self.assertEqual(exp["suites"]["rpc-compat"]["passed"], 1)
        self.assertEqual(len(notes), 1)
        self.assertIn("gone #2", notes[0])

    def test_suites_not_in_the_baseline_are_listed_and_added_by_update(self):
        (self.logs / "3-sync.json").write_text(json.dumps(suite("sync", [("a", True), ("b", False)])))
        exp = self.expected(1, [{"match": "eth_getProof", "issue": 1}])
        exp["suites"]["engine-api"] = {"passed": 0, "expected": []}
        self.assertEqual(gate.coverage(gate.results(self.logs), exp), (["engine-api"], ["sync"]))
        bad, rows, _ = gate.gate(self.logs, exp)
        self.assertIn("| sync (not in the baseline) | 2 | 1 | 1 | - |", rows)
        self.assertNotIn("sync", exp["suites"])
        self.assertEqual(bad, ["engine-api: no result"])
        _, _, notes = gate.gate(self.logs, exp, update=True)
        self.assertEqual(exp["suites"]["sync"], {"passed": 1, "expected": []})
        self.assertTrue(any(n.startswith("sync: added") for n in notes))

    def test_results_merge_files_of_one_suite(self):
        (self.logs / "2-rpc.json").write_text(json.dumps(suite("rpc-compat", [("eth_blockNumber", True)])))
        self.assertEqual(gate.results(self.logs)["rpc-compat"][:2], (3, 2))


if __name__ == "__main__":
    unittest.main()
