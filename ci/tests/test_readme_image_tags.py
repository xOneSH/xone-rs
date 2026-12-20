"""README.md describes the image tags that ci/publish.sh and docker.yml push."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ReadmeImageTags(unittest.TestCase):
    def test_readme_does_not_deny_a_latest_tag_that_is_pushed(self):
        readme = (ROOT / "README.md").read_text()
        pushed = [f for f in ("ci/publish.sh", ".github/workflows/docker.yml")
                  if re.search(r":latest|\blatest\b", (ROOT / f).read_text())]
        if pushed:
            self.assertNotRegex(readme, r"no `latest` tag", f"{pushed} push latest")
            self.assertIn("plus `latest`", readme)
            self.assertIn("pin a validator's image by digest", readme)


if __name__ == "__main__":
    unittest.main()
