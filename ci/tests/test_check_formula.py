"""Failing fixtures of ci/check-formula.sh: each breach in a copy of the formula must fail."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
FORMULA = (ROOT / "ops/packaging/homebrew/xone.rb").read_text()


def run(text):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "xone.rb"
        p.write_text(text)
        return subprocess.run([str(ROOT / "ci/check-formula.sh"), str(p)], capture_output=True, text=True)


# check-formula.sh parses the formula with `ruby -c`; a box without ruby skips, so `make check` goes on
@unittest.skipUnless(shutil.which("ruby"), "ruby is not installed")
class Formula(unittest.TestCase):
    def test_real_formula_passes(self):
        self.assertEqual(run(FORMULA).returncode, 0)

    def test_breaches_fail(self):
        sha = FORMULA.split('sha256 "')[1].split('"')[0]
        cases = {
            "no_check": FORMULA.replace(f'sha256 "{sha}"', "sha256 :no_check"),
            "short sha": FORMULA.replace(sha, sha[:40]),
            "rustup": FORMULA.replace("def install", 'def install\n    system "rustup", "toolchain", "install", "1.94.0"'),
            "curl": FORMULA.replace("def install", 'def install\n    system "curl", "-O", "https://x"'),
            "license": FORMULA.replace("AGPL-3.0-or-later", "MIT"),
            "no test": FORMULA.replace("xone --version", "xone"),
            "not ruby": FORMULA + "\nend end (",
        }
        for name, text in cases.items():
            r = run(text)
            self.assertEqual(r.returncode, 1, name + r.stdout)


if __name__ == "__main__":
    unittest.main()
