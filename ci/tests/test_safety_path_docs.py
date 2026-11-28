"""#820: every document names the signer safety record where the node opens it,
<datadir>/xone/safety (`services::safety_file::dir`, used by producer.rs), never datadir/safety."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BAD = re.compile(r"datadir/safety|<datadir>/safety|apothem/safety")


class SafetyPathDocs(unittest.TestCase):
    def test_no_document_names_the_old_path(self):
        code = (ROOT / "crates/xone-node/src/services/safety_file.rs").read_text()
        self.assertIn('join("xone").join("safety")', code)
        self.assertIn("safety_file::dir(", (ROOT / "crates/xone-node/src/services/producer.rs").read_text())
        bad = []
        for p in list((ROOT / "docs").rglob("*.md")) + list((ROOT / "ops").rglob("*.md")) + list((ROOT / "ops").rglob("*.sh")):
            if "docs/plans/" in str(p):
                continue  # dated audit notes quote the old text on purpose
            for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if BAD.search(line):
                    bad.append(f"{p.relative_to(ROOT)}:{i}: {line.strip()}")
        self.assertEqual(bad, [], "use <datadir>/xone/safety:\n" + "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
