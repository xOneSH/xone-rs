"""ci/check-nightly-pins.py: the real tree passes, an old pin fails."""
import datetime
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("nightly_pins", ROOT / "ci" / "check-nightly-pins.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class NightlyPins(unittest.TestCase):
    def test_known_nightlies_map_to_their_versions(self):
        # rustc --version of each toolchain
        self.assertEqual(mod.nightly_minor(datetime.date(2026, 3, 24)), 96)
        self.assertEqual(mod.nightly_minor(datetime.date(2026, 8, 21)), 100)

    def test_real_tree_passes(self):
        self.assertEqual(mod.check(ROOT), [])

    def test_a_pin_below_rust_version_fails(self):
        d = Path(tempfile.mkdtemp())
        try:
            shutil.copy(ROOT / "Cargo.toml", d / "Cargo.toml")
            (d / ".github" / "workflows").mkdir(parents=True)
            (d / "ci").mkdir()
            (d / ".github" / "workflows" / "x.yml").write_text("- run: cargo +nightly-2026-03-24 miri test\n")
            bad = mod.check(d)
            self.assertEqual(len(bad), 1)
            self.assertIn("nightly-2026-03-24 is 1.96", bad[0])
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
