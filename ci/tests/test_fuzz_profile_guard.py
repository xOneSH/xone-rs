"""The profile differential fuzz target is left out of the public tree. ci/fuzz-nightly.sh and fuzz/pq_seeds.py skip
it only when it is absent AND ci/public-snapshot-exclude.txt lists it; absent and not listed fails. A stand-in cargo
records its arguments; no real build runs."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET_GLOB = "fuzz/fuzz_targets/pq_profile_*.rs"
SEED_SCRIPT = "fuzz/pq_profile_seeds.py"


def tree_with(d, entries):
    tree = Path(d) / "tree"
    (tree / "ci").mkdir(parents=True)
    (tree / "fuzz/fuzz_targets").mkdir(parents=True)
    (tree / "ci/public-snapshot-exclude.txt").write_text("\n".join(["# comment", "docs/plans/"] + entries) + "\n")
    return tree


def nightly(present, listed, manifest=""):
    with tempfile.TemporaryDirectory() as d:
        tree = tree_with(d, [TARGET_GLOB + "  # note"] if listed else ["fuzz/fuzz_targets/other.rs"])
        shutil.copy(ROOT / "ci/fuzz-nightly.sh", tree / "ci/fuzz-nightly.sh")
        (tree / "fuzz/Cargo.toml").write_text(manifest)
        if present:
            (tree / "fuzz/fuzz_targets/pq_profile_stub.rs").write_text("// stand-in\n")
        bindir = Path(d) / "bin"
        bindir.mkdir()
        log = Path(d) / "cargo.log"
        cargo = bindir / "cargo"
        cargo.write_text('#!/bin/sh\necho "$@" >> "%s"\n[ "$2 $3" = "fuzz list" ] && echo pq_mldsa_diff\nexit 0\n' % log)
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"])
        r = subprocess.run(["bash", str(tree / "ci/fuzz-nightly.sh"), "1"], capture_output=True, text=True, env=env)
        calls = log.read_text().splitlines() if log.exists() else []
        return r, calls


def seeds(present, listed):
    with tempfile.TemporaryDirectory() as d:
        tree = tree_with(d, [SEED_SCRIPT] if listed else ["fuzz/other.py"])
        shutil.copy(ROOT / "fuzz/pq_seeds.py", tree / "fuzz/pq_seeds.py")
        if present:
            # a stand-in, so the test also runs in the public tree, which has no real one
            (tree / SEED_SCRIPT).write_text(
                "import os, sys\nos.makedirs(os.path.join(sys.argv[1], 'pq_profile_stub'), exist_ok=True)\n"
                "open(os.path.join(sys.argv[1], 'pq_profile_stub', 's0'), 'wb').write(b'x')\n")
        out = Path(d) / "corpus"
        r = subprocess.run([sys.executable, "-I", str(tree / "fuzz/pq_seeds.py"), str(out)], capture_output=True, text=True)
        dirs = sorted(p.name for p in out.iterdir()) if out.exists() else []
        return r, dirs


class FuzzNightlyGuard(unittest.TestCase):
    def test_present_builds_and_runs_with_the_lab_feature(self):
        r, calls = nightly(True, False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("+nightly fuzz build --features pq-profiles-lab", calls)
        self.assertTrue(any(c.startswith("+nightly fuzz run --features pq-profiles-lab pq_mldsa_diff") for c in calls))
        self.assertNotIn("SKIPPED", r.stdout)

    def test_absent_and_listed_skips_the_feature_only(self):
        r, calls = nightly(False, True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("fuzz-nightly: SKIPPED the profile differential targets", r.stdout)
        self.assertIn("+nightly fuzz build", calls)
        self.assertFalse(any("pq-profiles-lab" in c for c in calls))
        self.assertTrue(any(c.startswith("+nightly fuzz run pq_mldsa_diff") for c in calls))

    def test_absent_and_not_listed_fails_before_any_build(self):
        r, calls = nightly(False, False)
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not list it", r.stderr)
        self.assertEqual(calls, [])


    def test_a_bin_whose_file_is_missing_is_named_before_cargo_runs(self):
        manifest = '[package]\nname = "f"\n\n[[bin]]\nname = "gone_target"\npath = "fuzz_targets/gone_target.rs"\ntest = false\n'
        r, calls = nightly(True, False, manifest)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[[bin]] gone_target points at fuzz/fuzz_targets/gone_target.rs, which is not in this tree", r.stderr)
        self.assertNotIn("Cargo.lock", r.stderr)
        self.assertEqual(calls, [])

    def test_bins_whose_files_exist_pass_the_check(self):
        manifest = '[[bin]]\nname = "pq_profile_stub"\npath = "fuzz_targets/pq_profile_stub.rs"\n\n[dependencies]\n'
        r, calls = nightly(True, False, manifest)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("+nightly fuzz build --features pq-profiles-lab", calls)


class SeedScriptGuard(unittest.TestCase):
    def test_present_writes_the_profile_seeds(self):
        r, dirs = seeds(True, False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any(x.startswith("pq_profile_") for x in dirs))
        self.assertIn("pq_mldsa_diff", dirs)

    def test_absent_and_listed_skips_them(self):
        r, dirs = seeds(False, True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SKIPPED the profile differential seeds", r.stderr)
        self.assertFalse(any(x.startswith("pq_profile_") for x in dirs))
        self.assertIn("pq_qc_decode", dirs)

    def test_absent_and_not_listed_fails(self):
        r, _ = seeds(False, False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is missing and is not listed", r.stderr)


if __name__ == "__main__":
    unittest.main()
