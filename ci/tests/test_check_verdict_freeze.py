"""ci/check-verdict-freeze.sh: a lockfile bump of a covered crate, a git revision change, a loose
pin or a stale lab verdict record fails; the tree as committed passes."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "ci" / "check-verdict-freeze.sh"


def run(**paths):
    env = dict(os.environ, **{k: str(v) for k, v in paths.items()})
    return subprocess.run(["bash", str(CHECK)], env=env, capture_output=True, text=True)


class VerdictFreeze(unittest.TestCase):
    def test_the_committed_tree_passes(self):
        r = run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("check-verdict-freeze: PASS", r.stdout)

    def test_a_lockfile_only_bump_fails(self):
        lock = (ROOT / "Cargo.lock").read_text()
        bumped = lock.replace('name = "ml-dsa"\nversion = "0.1.2"', 'name = "ml-dsa"\nversion = "0.1.3"')
        self.assertNotEqual(lock, bumped)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Cargo.lock"
            p.write_text(bumped)
            r = run(LOCK=p)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL (a): ml-dsa is 0.1.3", r.stdout)

    def test_a_lockfile_only_bump_of_sha3_fn_dsa_or_slh_dsa_fails(self):
        lock = (ROOT / "Cargo.lock").read_text()
        cases = [
            (
                'name = "sha3"\nversion = "0.10.9"',
                'name = "sha3"\nversion = "0.10.10"',
                "FAIL (a): sha3 is 0.10.10 0.11.0 0.12.0",
            ),
            (
                'name = "sha3"\nversion = "0.12.0"',
                'name = "sha3"\nversion = "0.12.1"',
                "FAIL (a): sha3 is 0.10.9 0.11.0 0.12.1",
            ),
            (
                'name = "fn-dsa"\nversion = "0.4.0"',
                'name = "fn-dsa"\nversion = "0.4.1"',
                "FAIL (a): fn-dsa is 0.4.1",
            ),
            (
                'name = "slh-dsa"\nversion = "0.2.0"',
                'name = "slh-dsa"\nversion = "0.2.1"',
                "FAIL (a): slh-dsa is 0.2.1",
            ),
        ]
        for old, new, needle in cases:
            bumped = lock.replace(old, new, 1)
            self.assertNotEqual(lock, bumped, old)
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "Cargo.lock"
                p.write_text(bumped)
                r = run(LOCK=p)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(needle, r.stdout)

    def test_a_leanvm_rev_change_with_the_same_version_fails(self):
        lock = (ROOT / "Cargo.lock").read_text()
        old = "0f4c99b4d19dfaec289f8710a3f31c48d5b82474"
        new = "0f4c99b4d19dfaec289f8710a3f31c48d5b82475"
        self.assertIn(old, lock)
        bumped = lock.replace(old, new)
        self.assertNotEqual(lock, bumped)
        self.assertEqual(bumped.count('version = "0.1.0"'), lock.count('version = "0.1.0"'))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Cargo.lock"
            p.write_text(bumped)
            r = run(LOCK=p)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(
            "FAIL (a): lean_xmss is 0.1.0@0f4c99b4d19dfaec289f8710a3f31c48d5b82475",
            r.stdout,
        )

    def test_a_native_backend_bump_fails(self):
        lock = (ROOT / "Cargo.lock").read_text()
        bumped = lock.replace('name = "secp256k1-sys"\nversion = "0.14.1"', 'name = "secp256k1-sys"\nversion = "0.14.2"')
        self.assertNotEqual(lock, bumped)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Cargo.lock"
            p.write_text(bumped)
            r = run(LOCK=p)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL (a): secp256k1-sys", r.stdout)

    def test_a_stale_lab_verdict_record_fails(self):
        v = (ROOT / "labs/pq/testdata/verdict-freeze/verdicts.tsv").read_text()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "verdicts.tsv"
            p.write_text(v.replace("# pin ml-dsa 0.1.2", "# pin ml-dsa 0.1.1"))
            r = run(VERDICTS=p)
        self.assertEqual(r.returncode, 1)
        self.assertIn("FAIL (c): verdicts.tsv pins ml-dsa 0.1.1", r.stdout)


if __name__ == "__main__":
    unittest.main()
