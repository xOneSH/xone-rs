"""The PQ fuzz targets run through the repository's fuzz runner, ci/fuzz-nightly.sh.

The issue's acceptance names a slot script that this repository does not have. The runner is
ci/fuzz-nightly.sh: it runs the targets `cargo fuzz list` prints, which are the [[bin]] entries of
fuzz/Cargo.toml, from fuzz/corpus/<target>. These checks keep the PQ targets, their seeds and the
docs/pq text on that runner."""
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/pq/precompile-lab.md"


class PqFuzzRunner(unittest.TestCase):
    def pq_targets(self):
        return sorted(p.stem for p in (ROOT / "fuzz/fuzz_targets").glob("pq_*.rs"))

    def test_every_pq_target_is_a_cargo_fuzz_bin(self):
        bins = {b["name"]: b["path"] for b in tomllib.loads((ROOT / "fuzz/Cargo.toml").read_text())["bin"]}
        self.assertGreaterEqual(len(self.pq_targets()), 5)
        for t in self.pq_targets():
            self.assertEqual(bins.get(t), f"fuzz_targets/{t}.rs",
                             f"{t}: add a [[bin]] to fuzz/Cargo.toml, or ci/fuzz-nightly.sh never runs it")

    def test_every_pq_target_has_committed_seeds(self):
        for t in self.pq_targets():
            seeds = list((ROOT / "fuzz/corpus" / t).glob("*"))
            self.assertTrue(seeds, f"{t}: no seeds in fuzz/corpus/{t} (python3 -I fuzz/pq_seeds.py fuzz/corpus)")

    def test_the_docs_name_the_real_runner_and_only_scripts_that_exist(self):
        text = DOC.read_text()
        self.assertIn("ci/fuzz-nightly.sh", text)
        for path in set(re.findall(r"`((?:ci|fuzz|labs|conformance)/[^` ]+\.(?:sh|py))", text)):
            self.assertTrue((ROOT / path).exists(), f"docs/pq/precompile-lab.md names {path}, which does not exist")
        # the slot script of the issue text may be named only to say it does not exist
        for line in text.splitlines():
            if "cargo-slot.sh" in line:
                self.assertIn("no `cargo-slot.sh`", line)

    def test_the_runner_takes_a_target_list(self):
        script = (ROOT / "ci/fuzz-nightly.sh").read_text()
        self.assertIn("ci/fuzz-nightly.sh [seconds-per-target] [target ...]", script)
        # macOS bash 3.2 has no mapfile; the build hosts run the same script
        self.assertNotIn("mapfile -t", script)


if __name__ == "__main__":
    unittest.main()
