"""ci/check-reth-pin.sh: the reth git revision lives only in the root [workspace.dependencies]."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/check-reth-pin.sh"
PIN = 'reth-ecies = { git = "https://github.com/paradigmxyz/reth", rev = "abc" }\n'


def run(root):
    return subprocess.run(["bash", str(SCRIPT), str(root)], capture_output=True, text=True, check=False)


class RethPinTest(unittest.TestCase):
    def tree(self, root_toml, member_toml):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "Cargo.toml").write_text(root_toml)
        (d / "crates/a").mkdir(parents=True)
        (d / "crates/a/Cargo.toml").write_text(member_toml)
        (d / "fuzz").mkdir()
        (d / "fuzz/Cargo.toml").write_text("[dependencies]\n" + PIN)
        return d

    def test_the_tree_passes(self):
        r = run(ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_one_workspace_entry_passes(self):
        d = self.tree("[workspace.dependencies]\n" + PIN, "[dependencies]\nreth-ecies.workspace = true\n")
        self.assertEqual(run(d).returncode, 0)

    def test_a_member_with_its_own_reth_rev_fails(self):
        d = self.tree("[workspace.dependencies]\n" + PIN, "[dependencies]\n" + PIN)
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("crates/a/Cargo.toml", r.stderr)

    def test_a_root_entry_outside_workspace_dependencies_fails(self):
        d = self.tree("[workspace.dependencies]\n\n[patch.crates-io]\n" + PIN, "[dependencies]\n")
        self.assertEqual(run(d).returncode, 1)


if __name__ == "__main__":
    unittest.main()
