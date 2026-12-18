"""Failing fixtures of ci/check-hive-counts.py: a quoted count that leaves the gate baseline must exit 1."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "check-hive-counts.py"
KEEP = ["README.md", "conformance/hive/expected-failures.json"]


def copy():
    d = Path(tempfile.mkdtemp())
    for k in KEEP:
        s, t = ROOT / k, d / k
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(s, t)
    return d


def run(d):
    return subprocess.run(["python3", "-I", str(SCRIPT), str(d)], capture_output=True, text=True)


def edit(d, old, new):
    f = d / "README.md"
    text = f.read_text()
    assert old in text, old
    f.write_text(text.replace(old, new, 1))


class HiveCounts(unittest.TestCase):
    def test_real_tree_passes(self):
        r = run(ROOT)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_stale_graphql_count_fails(self):
        d = copy()
        edit(d, "| 50/52 (Hive", "| 48/52 (Hive")
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("graphql is 48/52", r.stdout)

    def test_discv5_count_without_the_expected_failure_fails(self):
        d = copy()
        edit(d, "discv5 9/11", "discv5 11/11")
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("discv5 is 11/11", r.stdout)

    def test_missing_count_fails(self):
        d = copy()
        edit(d, "discv5 9/11, ", "")
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("quotes no passed count for discv5", r.stdout)


if __name__ == "__main__":
    unittest.main()
