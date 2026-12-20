"""The consume-engine --sim.limit of conformance/hive/run.sh, applied to sample fixture ids.

EELS applies the limit with re.match on the pytest node id (pytest-regex), so the same call is used here.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
OLD = r".*tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam).*"
P = "tests/%s/eip0000_x/test_x.py::test_x[%s-blockchain_test_engine]"
TRANSITION = [
    P % ("amsterdam", "fork_BPO2ToAmsterdamAtTime15k-a"),
    P % ("berlin", "fork_BPO2ToAmsterdamAtTime15k-b"),
    P % ("prague", "fork_BPO2ToAmsterdamAtTime15k-c"),
]
KEPT = [
    P % ("osaka", "fork_Osaka-a"),
    P % ("amsterdam", "fork_Amsterdam-a"),
    P % ("osaka", "fork_OsakaToBPO1AtTime15k-a"),
    P % ("osaka", "fork_AmsterdamToBPOIncreaseAtTime15k-a"),
]
SKIPPED = [
    P % ("prague", "fork_Prague-a"),
    P % ("berlin", "fork_Amsterdam-a"),
    P % ("osaka", "fork_BPO2-a"),
    P % ("osaka", "fork_BPO1ToBPO2AtTime15k-a"),
]


def run_sh_limit():
    for line in (ROOT / "conformance/hive/run.sh").read_text().splitlines():
        m = re.match(r"eest_limit='(.*)'$", line)
        if m:
            return m.group(1)
    raise AssertionError("eest_limit not found in run.sh")


class RunShSelection(unittest.TestCase):
    def test_transition_fixtures_selected(self):
        limit = re.compile(run_sh_limit())
        for i in TRANSITION:
            self.assertTrue(limit.match(i), i)

    def test_old_selection_unchanged(self):
        limit = re.compile(run_sh_limit())
        old = re.compile(OLD)
        for i in KEPT:
            self.assertTrue(limit.match(i) and old.match(i), i)
        for i in SKIPPED:
            self.assertFalse(limit.match(i) or old.match(i), i)

    def test_old_regex_misses_transition(self):
        old = re.compile(OLD)
        for i in TRANSITION:
            self.assertFalse(old.match(i), i)

    def test_limit_used_by_consume_engine(self):
        text = (ROOT / "conformance/hive/run.sh").read_text()
        self.assertIn('--sim.limit "$eest_limit"', text)


if __name__ == "__main__":
    unittest.main()
