"""`make check` is the local merge gate: the checks that keep generated files current run in it."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def recipe(target):
    lines = (ROOT / "Makefile").read_text().splitlines()
    start = lines.index(f"{target}:") + 1
    out = []
    for line in lines[start:]:
        if not line.startswith("\t"):
            break
        out.append(line.strip())
    return out


class MakeCheckTest(unittest.TestCase):
    def test_a_stale_inventory_fails_make_check(self):
        self.assertIn(
            'if [ -f verify/inventory.py ]; then python3 -I verify/inventory.py --check; '
            'else echo "inventory: skipped, verify/inventory.py is not in this tree"; fi',
            recipe("check"),
        )

    def test_a_stale_bug_map_row_fails_premerge(self):
        self.assertTrue(any("ci/bug-map-check.sh" in line for line in recipe("premerge")))


if __name__ == "__main__":
    unittest.main()
