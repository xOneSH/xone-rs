"""ci/check-leanvm-deps.py: the real tree passes; a leanVM prover package or a second manifest fails."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("leanvm_deps", ROOT / "ci" / "check-leanvm-deps.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

SRC = "git+https://github.com/leanEthereum/leanVM?rev=0123#0123"


def lock(*names):
    return "".join(f'[[package]]\nname = "{n}"\nversion = "0.1.0"\nsource = "{SRC}"\n\n' for n in names)


class LeanvmDeps(unittest.TestCase):
    def test_real_tree_passes(self):
        self.assertEqual(mod.check(ROOT), [])

    def test_the_signer_and_its_hash_pass(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "Cargo.lock").write_text(lock("lean_xmss", "keccak256"))
            self.assertEqual(mod.check(d), [])
        finally:
            shutil.rmtree(d)

    def test_a_prover_package_in_a_lab_lock_fails(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "labs" / "x").mkdir(parents=True)
            (d / "labs" / "x" / "Cargo.lock").write_text(lock("lean_xmss", "lean_vm"))
            bad = mod.check(d)
            self.assertEqual(len(bad), 1)
            self.assertIn("lean_vm", bad[0])
            self.assertIn("labs/x/Cargo.lock", bad[0])
        finally:
            shutil.rmtree(d)

    def test_a_second_workspace_crate_with_the_dependency_fails(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "crates" / "other").mkdir(parents=True)
            (d / "crates" / "other" / "Cargo.toml").write_text(
                '[dependencies]\nlean_xmss = { git = "https://github.com/leanEthereum/leanVM", rev = "0123" }\n'
            )
            bad = mod.check(d)
            self.assertEqual(len(bad), 1)
            self.assertIn("crates/other/Cargo.toml", bad[0])
            (d / "crates" / "xone-pq-profile").mkdir()
            (d / "crates" / "xone-pq-profile" / "Cargo.toml").write_text(
                '[dependencies]\nlean_xmss = { git = "https://github.com/leanEthereum/leanVM", rev = "0123" }\n'
            )
            self.assertEqual(len(mod.check(d)), 1)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
