"""Failing fixtures of ci/lints-ok.py."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("lints_ok", ROOT / "ci" / "lints-ok.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

WS = {"workspace": {"lints": {"rust": {"unsafe_code": "forbid"}, "clippy": {"unwrap_used": "deny", "expect_used": "deny"}}}}


class LintsOk(unittest.TestCase):
    def test_workspace_true_passes(self):
        self.assertIsNone(mod.check({"lints": {"workspace": True}}, WS))

    def test_own_superset_passes(self):
        c = {"lints": {"rust": {"unsafe_code": "forbid"}, "clippy": {"unwrap_used": "deny", "expect_used": "deny", "x": "warn"}}}
        self.assertIsNone(mod.check(c, WS))

    def test_missing_or_weaker_lint_fails(self):
        for c in (
            {},
            {"lints": {"rust": {"unsafe_code": "deny"}, "clippy": {"unwrap_used": "deny"}}},
            {"lints": {"rust": {"unsafe_code": "deny"}, "clippy": {"unwrap_used": "warn", "expect_used": "deny"}}},
            {"lints": {"rust": {"unsafe_code": "deny"}, "clippy": {"unwrap_used": "deny", "expect_used": "deny"}}},
            {"lints": {"rust": {"unsafe_code": "allow"}, "clippy": {"unwrap_used": "deny", "expect_used": "deny"}}},
            {"lints": {"rust": {}, "clippy": {"unwrap_used": "deny", "expect_used": "deny"}}},
        ):
            self.assertIsNotNone(mod.check(c, WS), c)

    def test_the_real_crates_pass(self):
        import tomllib
        root = tomllib.loads((ROOT / "Cargo.toml").read_text())
        for d in sorted((ROOT / "crates").iterdir()):
            m = d / "Cargo.toml"
            if m.exists() and (d / "clippy.toml").exists():
                self.assertIsNone(mod.check(tomllib.loads(m.read_text()), root), d.name)


if __name__ == "__main__":
    unittest.main()
