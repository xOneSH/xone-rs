"""The pull request template keeps the sections the review reads."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / ".github/PULL_REQUEST_TEMPLATE.md"

REQUIRED = (
    "## Evidence per acceptance row",
    "## Ponytail rung",
    "## Merge danger",
    "## Gate (final commit)",
    "## Consensus change",
    "## Contributor License Agreement",
)


class PullRequestTemplateTest(unittest.TestCase):
    def test_required_headings_stay(self):
        text = TEMPLATE.read_text(encoding="utf-8")
        missing = [h for h in REQUIRED if h not in text]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
