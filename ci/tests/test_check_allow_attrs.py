"""ci/check-allow-attrs.py: an expect-only crate holds no #[allow] lint attribute."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_allow_attrs", ROOT / "ci/check-allow-attrs.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class CheckAllowAttrsTest(unittest.TestCase):
    def test_allow_forms_are_matched(self):
        for line in ("#![allow(clippy::unwrap_used, clippy::expect_used)]",
                     "    #[allow(clippy::unwrap_used)] // why",
                     '#[cfg_attr(test, allow(clippy::expect_used))]'):
            self.assertTrue(mod.ALLOW.search(line), line)

    def test_expect_and_comments_are_not(self):
        for line in ('#![expect(clippy::unwrap_used, reason = "a panic is the report")]',
                     "// #[allow(dead_code)] was here",
                     "let allow = vec![];"):
            self.assertFalse(mod.ALLOW.search(line.split("//", 1)[0]), line)

    def test_every_expect_only_crate_is_clean(self):
        self.assertEqual([b for c in mod.EXPECT_ONLY for b in mod.offences(c)], [])


if __name__ == "__main__":
    unittest.main()
