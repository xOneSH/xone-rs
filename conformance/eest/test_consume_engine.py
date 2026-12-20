import json, stat, tempfile, unittest
from pathlib import Path
import consume_engine as ce

ce._real_baseline = ce.baseline  # other tests replace ce.baseline

FAKE = """#!/bin/sh
# fake hive: results-root is the arg after --results-root; $FAKE_FAIL names a fork that writes no result
while [ $# -gt 0 ]; do [ "$1" = --results-root ] && R=$2; [ "$1" = --sim.limit ] && L=$2; shift; done
case "$L" in *"$FAKE_FAIL"*) exit 1;; esac
mkdir -p "$R"
[ -n "$FAKE_PARTIAL" ] && { echo '{"name":"eels/consume-engine","testCases":{"1":{"name":"a","summaryResult":{"pass":false,"details":"Test was terminated by host"}}}}' > "$R/s.json"; exit 1; }
echo '{"name":"eels/consume-engine","testCases":{"1":{"name":"a","summaryResult":{"pass":true}},"2":{"name":"b","summaryResult":{"pass":true}}}}' > "$R/s.json"
"""


class T(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.hive = self.d / "hive"
        self.hive.mkdir()
        h = self.hive / "hive"
        h.write_text(FAKE)
        h.chmod(h.stat().st_mode | stat.S_IXUSR)
        (self.d / "xone").write_text("x")
        self.out = self.d / "out"

    def m(self):
        return ce.meta(self.hive, self.d / "xone", "v21.0.3")

    def test_stale_record_plus_interrupt_is_not_run(self):
        ce.baseline = lambda *a: 4
        self.assertEqual(self.go("nothing"), 0)  # old binary: both forks PASS, COMPLETE
        (self.d / "xone").write_text("new binary")
        real = ce.run_fork
        def boom(*a):
            raise KeyboardInterrupt
        ce.run_fork = boom
        try:
            self.assertEqual(self.go("nothing"), 1)  # interrupted in the first fork
        finally:
            ce.run_fork = real
        text, complete = ce.summary(self.out, ["Osaka", "Amsterdam"], self.m())
        self.assertFalse(complete)
        self.assertEqual(text.count("| NOT RUN |"), 2)
        self.assertFalse(list(self.out.glob("*.json")))

    def go(self, fail, *extra):
        import os
        os.environ["FAKE_FAIL"] = fail
        return ce.main([str(self.hive), str(self.d / "xone"), "--out", str(self.out), "--forks", "Osaka,Amsterdam", *extra])

    def test_partial_is_not_run_then_resume(self):
        self.assertEqual(self.go("fork_Amsterdam"), 1)
        text, complete = ce.summary(self.out, ["Osaka", "Amsterdam"], self.m())
        self.assertFalse(complete)
        self.assertIn("| Amsterdam | - | - | - | NOT RUN |", text)
        self.assertIn("| Osaka | 2 | 2 | 0 | PASS |", text)
        self.assertEqual(self.go("nothing"), 1)  # Osaka skipped, Amsterdam runs; 4 cases < baseline
        ce.baseline = lambda *a: 4
        self.assertTrue(ce.summary(self.out, ["Osaka", "Amsterdam"], self.m())[1])  # full count reached: COMPLETE
        self.assertEqual(json.loads((self.out / "Amsterdam.json").read_text())["run"], 2)


    def test_partial_file_is_not_run_and_short_total_is_incomplete(self):
        import os
        os.environ["FAKE_PARTIAL"] = "1"
        try:
            self.assertEqual(self.go("nothing"), 1)
        finally:
            del os.environ["FAKE_PARTIAL"]
        self.assertFalse(list(self.out.glob("*.json")))  # nothing saved as finished
        self.assertEqual(self.go("nothing"), 1)  # 2 cases per fork, far below the 7647 baseline
        text, complete = ce.summary(self.out, ["Osaka", "Amsterdam"], self.m())
        self.assertIn("< baseline", text)
        self.assertFalse(complete)

    def test_limits_cover_gate_limit(self):
        self.assertEqual(ce.sim_limit("Osaka"), ".*tests/(osaka|amsterdam)/.*fork_Osaka.*")
        self.assertEqual(ce.sim_limit("Amsterdam"), ".*tests/(osaka|amsterdam)/.*fork_Amsterdam.*")
        self.assertEqual(ce.sim_limit(ce.TRANSITION), ".*fork_BPO2ToAmsterdamAtTime15k.*")

    def test_hegota_forks_and_tag(self):
        import re
        self.assertEqual(ce.sim_limit("AmsterdamToBogotaAtTime15k"), ".*fork_AmsterdamToBogotaAtTime15k.*")
        lim = ce.sim_limit("Bogota")
        ids = {
            "tests/bogota/eip8141_frame_transactions/test_x.py::test_a[fork_Bogota-blockchain_test_engine-x]": True,
            "tests/spurious_dragon/eip161/test_y.py::test_b[fork_Bogota-blockchain_test_engine_from_state_test-y]": True,
            "tests/osaka/eip7918/test_z.py::test_c[fork_BogotaBPOIncrease-blockchain_test_engine-z]": False,
            "tests/amsterdam/test_w.py::test_d[fork_AmsterdamToBogotaAtTime15k-blockchain_test_engine-w]": False,
        }
        for i, want in ids.items():
            self.assertEqual(bool(re.match(lim, i)), want, i)
        self.assertEqual(ce.image_tag("tests@v21.0.3"), "v21.0.3")
        self.assertEqual(ce.image_tag("v21.0.3"), "v21.0.3")
        self.assertEqual(ce.image_tag("tests-hegota-devnet@v0.1.0"), "hegota-devnet-v0.1.0")
        self.assertEqual(ce.image_tag("tests-glamsterdam-devnet@v8.1.4"), "glamsterdam-devnet-v8.1.4")
        with self.assertRaises(ValueError):
            ce.image_tag("fixtures@v1")
        # the Hegota tag runs the pinned image digest and has its own baseline, not the Amsterdam 7647
        t = ce.build_tag("tests-hegota-devnet@v0.1.0")
        self.assertTrue(t.startswith("hegota-devnet-v0.1.0@sha256:") and len(t) == len("hegota-devnet-v0.1.0@sha256:") + 64, t)
        self.assertEqual(ce.build_tag("v21.0.3"), "v21.0.3")
        real = ce.__dict__.get("_real_baseline")
        self.assertIsNotNone(real)
        self.assertEqual(real("tests-hegota-devnet@v0.1.0"), 0)
        self.assertEqual(real("v21.0.3"), 7647)


if __name__ == "__main__":
    unittest.main()
