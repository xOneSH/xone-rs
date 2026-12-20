"""ci/check-ecies-pin.sh: the vendored reth-ecies copy names the pinned reth revision."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/check-ecies-pin.sh"


def run(root):
    return subprocess.run(["bash", str(SCRIPT), str(root)], capture_output=True, text=True, check=False)


class EciesPinTest(unittest.TestCase):
    def tree(self, pin, line1):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "Cargo.toml").write_text(
            f'reth-ecies = {{ git = "https://github.com/paradigmxyz/reth", rev = "{pin}" }}\n'
        )
        m = d / "crates/xone-net/src/ecies_pq"
        m.mkdir(parents=True)
        (m / "mod.rs").write_text(line1 + "\n//! more\n")
        return d

    def test_the_tree_passes(self):
        r = run(ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_same_prefix_passes(self):
        d = self.tree("b9abbcc1b982755baa9021e6874e2e58936ca65f", "//! Vendored (reth rev b9abbcc1, MIT)")
        self.assertEqual(run(d).returncode, 0)

    def test_another_revision_fails(self):
        d = self.tree("b9abbcc1b982755baa9021e6874e2e58936ca65f", "//! Vendored (reth rev deadbeef, MIT)")
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("deadbeef", r.stderr)

    def test_a_missing_rev_fails(self):
        d = self.tree("b9abbcc1", "//! Vendored copy, no revision")
        self.assertEqual(run(d).returncode, 1)


if __name__ == "__main__":
    unittest.main()
