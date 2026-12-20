"""ci/check-features.sh: the lab build of the binary is skipped only when its audit module is absent AND listed in
ci/public-snapshot-exclude.txt. A stand-in cargo records its arguments; no real build runs."""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT = "bin/xone/src/cmd/pq_profile_audit.rs"
LAB_LINE = "-p xone --features pq-profiles-lab"


def run(present, listed):
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "tree"
        (tree / "ci").mkdir(parents=True)
        shutil.copy(ROOT / "ci/check-features.sh", tree / "ci/check-features.sh")
        entries = ["# comment", "docs/plans/"] + ([AUDIT + "  # trailing note"] if listed else ["bin/xone/src/cmd/other.rs"])
        (tree / "ci/public-snapshot-exclude.txt").write_text("\n".join(entries) + "\n")
        if present:
            (tree / AUDIT).parent.mkdir(parents=True)
            (tree / AUDIT).write_text("// stand-in\n")
        bindir = Path(d) / "bin"
        bindir.mkdir()
        log = Path(d) / "cargo.log"
        cargo = bindir / "cargo"
        cargo.write_text('#!/bin/sh\necho "$@" >> "%s"\n' % log)
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"])
        r = subprocess.run(["bash", str(tree / "ci/check-features.sh")], capture_output=True, text=True, env=env)
        calls = log.read_text().splitlines() if log.exists() else []
        return r, calls


class CheckFeaturesGuard(unittest.TestCase):
    def test_present_runs_the_lab_build(self):
        r, calls = run(True, False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any(LAB_LINE in c for c in calls))
        self.assertNotIn("SKIPPED", r.stdout)

    def test_absent_and_listed_skips_only_that_line(self):
        r, calls = run(False, True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SKIPPED xone --features pq-profiles-lab", r.stdout)
        self.assertFalse(any(LAB_LINE in c for c in calls))
        self.assertTrue(any("-p xone-node --features pq-profiles-lab" in c for c in calls))
        self.assertTrue(any("--profile profiling" in c for c in calls))
        self.assertIn("check-features: PASS", r.stdout)

    def test_absent_and_not_listed_fails(self):
        r, calls = run(False, False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("is missing and is not listed", r.stderr)
        self.assertFalse(any(LAB_LINE in c for c in calls))
        self.assertNotIn("check-features: PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
