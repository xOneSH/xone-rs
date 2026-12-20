"""Functions named by the verify-invariants skill still exist in the tree."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / ".cursor/skills/verify-invariants/SKILL.md"
DECL = re.compile(r"\b(?:fn|struct|enum|trait|type)\s+([A-Za-z0-9_]+)\b")


def expand(token):
    token = token.strip().strip("`")
    brace = re.match(r"^(.*)\{([^}]+)\}(\.[A-Za-z0-9]+)$", token)
    if brace:
        return [brace.group(1) + part + brace.group(3) for part in brace.group(2).split(",")]
    return [token]


def find_file(suffix):
    suffix = suffix.strip().strip("`")
    hits = [
        p for p in ROOT.rglob(Path(suffix).name)
        if p.is_file() and p.as_posix().endswith(suffix) and "target" not in p.parts and ".git" not in p.parts
    ]
    return hits


@unittest.skipUnless(SKILL.is_file(), ".cursor/skills is not in this tree")
class SkillCoverageTest(unittest.TestCase):
    def test_named_symbols_exist(self):
        rows = [
            line for line in SKILL.read_text(encoding="utf-8").splitlines()
            if line.startswith("|") and ".rs" in line and not line.startswith("| Check") and "---" not in line
        ]
        self.assertGreaterEqual(len(rows), 8, "coverage table missing")
        missing = []
        for row in rows:
            covers = row.strip().strip("|").split("|")[-1]
            for part in covers.split(";"):
                if ":" in part:
                    left, right = part.split(":", 1)
                else:
                    left, right = part, ""
                files = []
                for tok in re.findall(r"`[^`]+`", left):
                    files.extend(expand(tok))
                symbols = [s.split("::")[-1] for s in re.findall(r"`([^`]+)`", right)]
                symbols = [s for s in symbols if not s.endswith(".rs") and not s.endswith(".tla")]
                if not files:
                    missing.append(f"no file in {part.strip()}")
                    continue
                for name in files:
                    hits = find_file(name)
                    if not hits:
                        missing.append(name)
                        continue
                    decls = set()
                    for hit in hits:
                        decls.update(DECL.findall(hit.read_text(encoding="utf-8", errors="ignore")))
                    for sym in symbols:
                        if sym not in decls:
                            missing.append(f"{name}::{sym}")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
