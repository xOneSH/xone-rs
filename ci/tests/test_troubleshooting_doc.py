"""#682: every row of the troubleshooting guide names a detection command and a recovery, the
tools it names exist, and it never advises turning validation off."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/ops/troubleshooting.md"


class TroubleshootingDoc(unittest.TestCase):
    def test_rows_and_tools(self):
        text = DOC.read_text()
        rows = [l for l in text.splitlines() if re.match(r"^\| \d+ \|", l)]
        self.assertGreaterEqual(len(rows), 10)
        for r in rows:
            cells = [c.strip() for c in r.strip("|").split(" | ")]
            self.assertEqual(len(cells), 5, r)
            self.assertTrue(all(cells), r)
        for script in set(re.findall(r"ops/[\w./-]+\.sh", text)):
            self.assertTrue((ROOT / script).exists(), script)
        comp = (ROOT / "docs/cli/completions/xone.bash").read_text()
        for sub in set(re.findall(r"`xone ([a-z][a-z0-9-]+)", text)):
            key = "xone__subcmd__" + sub.replace("-", "__subcmd__")
            self.assertIn(key, comp, f"xone {sub}: no such subcommand")
        self.assertNotRegex(text.lower(), r"(disable|skip|turn off)[- ](block |state )?(validation|verification)")


if __name__ == "__main__":
    unittest.main()
