"""The Hive revm vs evm2 diff (conformance/hive/evm2_diff.py, evm2-diff.yaml) on synthetic libhive results."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HIVE = ROOT / "conformance/hive"
spec = importlib.util.spec_from_file_location("evm2_diff", HIVE / "evm2_diff.py")
evm2_diff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evm2_diff)


def suite(name, cases):
    """cases: (test name, client, pass)."""
    return {
        "name": name,
        "testCases": {
            str(i): {
                "name": n,
                "summaryResult": {"pass": ok},
                "clientInfo": {f"c{i}": {"name": client}},
            }
            for i, (n, client, ok) in enumerate(cases)
        },
    }


class Evm2Diff(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, cases, name="engine-api"):
        (self.logs / f"{name}.json").write_text(json.dumps(suite(name, cases)))

    def run_diff(self):
        return evm2_diff.main([str(self.logs)])

    def test_same_results_on_both_engines_pass(self):
        # simulators append the client name; the key drops it
        self.write([("Re-org (xoners_revm)", "xoners_revm", True),
                    ("Re-org (xoners_evm2)", "xoners_evm2", True),
                    ("Bad hash", "xoners_revm", False),
                    ("Bad hash", "xoners_evm2", False)])
        rows, bad, both = evm2_diff.diff(evm2_diff.load(self.logs))
        self.assertEqual((bad, both), ([], 2))
        self.assertEqual(rows["engine-api"], [2, 1, 1])
        self.assertEqual(self.run_diff(), 0)

    def test_a_test_that_passes_on_one_engine_only_fails(self):
        self.write([("t", "xoners_revm", True), ("t", "xoners_evm2", False)])
        _, bad, _ = evm2_diff.diff(evm2_diff.load(self.logs))
        self.assertEqual(bad, ["engine-api: t: xoners_revm pass, xoners_evm2 fail"])
        self.assertEqual(self.run_diff(), 1)

    def test_a_test_that_ran_on_one_engine_only_fails(self):
        self.write([("t", "xoners_revm", True), ("u", "xoners_evm2", True), ("u", "xoners_revm", True)])
        _, bad, _ = evm2_diff.diff(evm2_diff.load(self.logs))
        self.assertEqual(bad, ["engine-api: t: ran on xoners_revm only"])

    def test_a_helper_client_stays_with_the_named_engine(self):
        # Engine tests start a second image as a sync source. The name says which one is under test.
        data = {
            "name": "engine-api",
            "testCases": {
                "1": {
                    "name": "Sync (xoners_revm)",
                    "summaryResult": {"pass": True},
                    "clientInfo": {"a": {"name": "xoners_revm"}, "b": {"name": "xoners_revm"}},
                },
                "2": {
                    "name": "Sync (xoners_evm2)",
                    "summaryResult": {"pass": False},
                    "clientInfo": {"a": {"name": "xoners_evm2"}, "b": {"name": "xoners_revm"}},
                },
            },
        }
        (self.logs / "engine-api.json").write_text(json.dumps(data))
        _, bad, both = evm2_diff.diff(evm2_diff.load(self.logs))
        self.assertEqual(both, 1)
        self.assertEqual(bad, ["engine-api: Sync (): xoners_revm pass, xoners_evm2 fail"])

    def test_other_clients_and_no_overlap(self):
        self.write([("t", "go-ethereum", True)])
        self.assertEqual(evm2_diff.load(self.logs), {})
        self.assertEqual(self.run_diff(), 2)

    def test_since_skips_older_result_files(self):
        self.write([("t", "xoners_revm", True), ("t", "xoners_evm2", False)])
        self.assertEqual(evm2_diff.load(self.logs, since=4102444800.0), {})

    def test_client_file_builds_one_image_per_engine(self):
        text = (HIVE / "evm2-diff.yaml").read_text()
        for engine in ("revm", "evm2"):
            self.assertIn(f"nametag: {engine}\n  build_args:\n    exec_backend: {engine}", text)
        docker = (HIVE / "xoners/Dockerfile").read_text()
        self.assertIn("ARG exec_backend=", docker)
        self.assertIn("ENV XONE_EXEC_BACKEND=${exec_backend}", docker)
        self.assertIn('--exec.backend "$XONE_EXEC_BACKEND"', (HIVE / "xoners/xone.sh").read_text())


if __name__ == "__main__":
    unittest.main()
