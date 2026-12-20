"""conformance/hive/run-hegota.sh and conformance/eest/engine_versions.py on fake inputs.

The limit is applied with re.match on the pytest node id, as EELS does (pytest-regex). The script runs
against a fake hive binary that records its arguments; no Docker or network is used.
"""
from pathlib import Path
import json, os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "conformance" / "eest"))
import engine_versions  # noqa: E402

P = "tests/%s/eip0000_x/test_x.py::test_x[%s-blockchain_test_engine]"
SELECTED = [
    P % ("bogota", "fork_Bogota-a"),
    P % ("cancun", "fork_Bogota-b"),
    P % ("amsterdam", "fork_AmsterdamToBogotaAtTime15k-c"),
    P % ("berlin", "fork_AmsterdamToBogotaAtTime15k-d"),
]
SKIPPED = [
    P % ("bogota", "fork_BogotaBPOIncrease-a"),
    P % ("bogota", "fork_BogotaToBPODecreaseAtTime15k-a"),
    P % ("amsterdam", "fork_Amsterdam-a"),
    P % ("osaka", "fork_BPO2ToAmsterdamAtTime15k-a"),
]


def limit():
    for line in (ROOT / "conformance/hive/run-hegota.sh").read_text().splitlines():
        m = re.match(r"limit='(.*)'$", line)
        if m:
            return m.group(1)
    raise AssertionError("limit not found in run-hegota.sh")


class RunHegota(unittest.TestCase):
    def test_selection(self):
        lim = re.compile(limit())
        for i in SELECTED:
            self.assertTrue(lim.match(i), i)
        for i in SKIPPED:
            self.assertFalse(lim.match(i), i)

    def test_runs_each_simulator_on_the_pinned_digest(self):
        d = Path(tempfile.mkdtemp())
        try:
            hive = d / "hive"
            (hive / "clients").mkdir(parents=True)
            fake = hive / "hive"
            fake.write_text('#!/bin/sh\necho "$@" >> "$(dirname "$0")/calls.txt"\n')
            fake.chmod(0o755)
            (d / "xone").write_text("x")
            subprocess.run(["bash", str(ROOT / "conformance/hive/run-hegota.sh"), str(hive), str(d / "xone"), str(d / "out")],
                           check=True, capture_output=True, text=True)
            calls = (hive / "calls.txt").read_text().splitlines()
            images = json.loads((ROOT / "conformance/hive/expected-failures.json").read_text())["profiles"]["hegota-devnet-v0.1.0"]["images"]
            self.assertEqual(len(calls), 4, calls)
            for sim, call in zip(["consume-engine", "consume-enginex", "consume-reorg", "consume-sync"], calls):
                self.assertIn(f"--sim ethereum/eels/{sim} ", call)
                self.assertIn(f"tag=hegota-devnet-v0.1.0@{images[sim]}", call)
                self.assertIn("--client xoners", call)
                self.assertIn(f"--sim.limit {limit()}", call)
                self.assertRegex(images[sim], r"^sha256:[0-9a-f]{64}$")
            self.assertTrue((hive / "clients/xoners/xone").exists())
        finally:
            shutil.rmtree(d)


class EngineVersions(unittest.TestCase):
    def tree(self, version):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        f = d / "blockchain_tests_engine" / "for_bogota" / "x"
        f.mkdir(parents=True)
        case = {"engineNewPayloads": [{"newPayloadVersion": version, "forkchoiceUpdatedVersion": "4"}] * 2}
        (f / "a.json").write_text(json.dumps({"c1": case, "c2": case, "_info": {}}))
        r = d / "blockchain_tests_engine_reorg" / "for_bogota"
        r.mkdir(parents=True)
        (r / "b.json").write_text(json.dumps({"c3": {"steps": []}}))
        return d

    def test_counts_and_served(self):
        rows = engine_versions.scan(self.tree("5"), {"bogota"})
        self.assertEqual([(s, f, n, c) for s, f, n, c, _ in rows],
                         [("blockchain_tests_engine", "bogota", 1, 2), ("blockchain_tests_engine_reorg", "bogota", 1, 1)])
        self.assertEqual(dict(rows[0][4]), {("5", "4"): 4})
        self.assertIn("engine_newPayloadV5", engine_versions.served())
        self.assertEqual(engine_versions.main(["x", str(self.tree("5"))]), 0)

    def test_unserved_version_fails(self):
        self.assertEqual(engine_versions.main(["x", str(self.tree("99"))]), 1)


if __name__ == "__main__":
    unittest.main()
