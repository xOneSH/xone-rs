"""Failing fixtures of ci/check-book.py: each breach in a throwaway tree must exit 1."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "check-book.py"


def tree(summary, pages):
    d = Path(tempfile.mkdtemp())
    (d / "docs" / "book").mkdir(parents=True)
    (d / "docs" / "adr").mkdir()
    (d / "spec").mkdir()
    (d / "docs" / "book" / "spec").symlink_to("../../spec")
    (d / "docs" / "book" / "SUMMARY.md").write_text(summary)
    for name, text in pages.items():
        (d / name).write_text(text)
    return d


def run(d):
    return subprocess.run(["python3", "-I", str(SCRIPT), str(d)], capture_output=True, text=True)


class Book(unittest.TestCase):
    def test_good_tree_passes(self):
        d = tree("# Summary\n\n- [A](spec/a.md)\n", {"spec/a.md": "# A\n[b](b.md)\n", "spec/b.md": "# B\n"})
        self.assertEqual(run(d).returncode, 1)  # b.md is not listed
        (d / "docs/book/SUMMARY.md").write_text("# Summary\n\n- [A](spec/a.md)\n- [B](spec/b.md)\n")
        self.assertEqual(run(d).returncode, 0, run(d).stdout)

    def test_broken_link_fails(self):
        d = tree("# Summary\n\n- [A](spec/a.md)\n", {"spec/a.md": "[x](missing.md)\n"})
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("broken link missing.md", r.stdout)

    def test_summary_entry_without_file_fails(self):
        d = tree("# Summary\n\n- [A](spec/a.md)\n- [Z](spec/z.md)\n", {"spec/a.md": "# A\n"})
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no file spec/z.md", r.stdout)


if __name__ == "__main__":
    unittest.main()
