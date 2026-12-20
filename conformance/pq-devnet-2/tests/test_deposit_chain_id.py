"""Config intake: DEPOSIT_CHAIN_ID must equal the EL chainId. Local fixtures only, no network.

Run: python3 -m unittest discover -s conformance/pq-devnet-2/tests
"""
import subprocess
import sys
import unittest
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent
fx = here / "fixtures"


def run(*args):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)


class DepositChainId(unittest.TestCase):
    def test_equal_passes(self):
        r = run(root / "deposit_check.py", fx / "equal/genesis.json", fx / "equal/config.yaml")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("verified (deposit chain id) 708091750", r.stdout)

    def test_mismatch_fails_naming_both_values(self):
        r = run(root / "deposit_check.py", fx / "mismatch/genesis.json", fx / "mismatch/config.yaml")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("MISMATCH", r.stdout)
        self.assertIn("708091751", r.stdout)
        self.assertIn("708091750", r.stdout)

    def test_missing_key_fails(self):
        r = run(root / "deposit_check.py", fx / "equal/genesis.json", fx / "equal/genesis.json")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("MISMATCH", r.stdout)

    def test_manifest_is_consistent(self):
        r = run(root / "manifest.py", "check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_manifest_mismatch_fails(self):
        src = (root / "networks.toml").read_text()
        self.assertIn("deposit_chain_id = 708091750", src)
        import tempfile, shutil
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(root / "manifest.py", d)
            Path(d, "networks.toml").write_text(src.replace("deposit_chain_id = 708091750", "deposit_chain_id = 708091751"))
            r = run(Path(d) / "manifest.py", "check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("MISMATCH deposit chain id", r.stderr)

    def test_head_watch_wires_the_check(self):
        s = (root / "head-watch.sh").read_text()
        self.assertIn("deposit_check.py", s)
        self.assertIn("config.yaml", s)


if __name__ == "__main__":
    unittest.main()
