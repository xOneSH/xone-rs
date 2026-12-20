"""docs/spec/README.md must not restate the generated register's page count."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class SpecReadmeTest(unittest.TestCase):
    def test_no_hardcoded_page_count(self):
        text = (ROOT / "docs/spec/README.md").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"rule pages cited no geth", text),
            "the count lives in docs/spec/rule-register.md",
        )


if __name__ == "__main__":
    unittest.main()
