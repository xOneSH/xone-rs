"""fuzz/ is a member of the root workspace, so the root Cargo.lock pins its dependencies and every
`cargo ... --locked` gate fails when a dependency change leaves it behind. A separate fuzz workspace
had its own lockfile that went stale after several dependency changes:
nothing in the normal PR gates built it."""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class FuzzLockTest(unittest.TestCase):
    def test_fuzz_is_a_member_of_the_root_workspace(self):
        ws = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
        self.assertIn("fuzz", ws["members"],
                      "add \"fuzz\" to [workspace] members in the root Cargo.toml")
        fuzz = tomllib.loads((ROOT / "fuzz/Cargo.toml").read_text())
        self.assertNotIn("workspace", fuzz,
                         "fuzz/Cargo.toml must not declare its own [workspace]; the root Cargo.lock pins it")

    def test_fuzz_has_no_lockfile_of_its_own(self):
        self.assertFalse((ROOT / "fuzz/Cargo.lock").exists(),
                         "delete fuzz/Cargo.lock; the root Cargo.lock pins the fuzz crate")

    def test_the_nightly_run_refuses_a_stale_lock_before_building(self):
        script = (ROOT / "ci/fuzz-nightly.sh").read_text()
        check = script.index('cargo "+$tc" metadata --locked')
        self.assertLess(check, script.index('cargo "+$tc" fuzz build'))


if __name__ == "__main__":
    unittest.main()
