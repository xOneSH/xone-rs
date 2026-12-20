"""ci/build-maxperf.sh keeps the default features of the xone bin, so maxperf keeps jemalloc."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class MaxperfAllocator(unittest.TestCase):
    def test_build_maxperf_keeps_default_features(self):
        text = (ROOT / "ci" / "build-maxperf.sh").read_text()
        builds = [l for l in text.splitlines() if re.search(r"cargo (pgo \w+ -- cargo )?build", l)]
        self.assertTrue(builds, "no cargo build line found")
        for line in builds:
            self.assertNotIn("--no-default-features", line, line)

    def test_jemalloc_is_a_default_feature(self):
        manifest = (ROOT / "bin" / "xone" / "Cargo.toml").read_text()
        self.assertRegex(manifest, r'default\s*=\s*\[[^\]]*"jemalloc"')


if __name__ == "__main__":
    unittest.main()
