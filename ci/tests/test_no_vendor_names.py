"""Public policy text names no AI or tool vendor. The words are built from parts so this file does not spell them."""
import pathlib, re, unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORDS = ["cl" + "aude", "anthr" + "opic", "antr" + "opic", "chat" + "gpt", "open" + "ai", "cop" + "ilot", "gem" + "ini", "cur" + "sor", "gr" + "ok"]
FILES = ["CONTRIBUTING.md", "ci/check-commits.sh", "docs/pq/standards.md"]


class NoVendorNames(unittest.TestCase):
    def test_no_vendor_names(self):
        rx = re.compile(r"\b(?:" + "|".join(WORDS) + r")", re.I)
        hits = [f"{f}:{n}" for f in FILES for n, l in enumerate((ROOT / f).read_text().splitlines(), 1) if rx.search(l)]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
