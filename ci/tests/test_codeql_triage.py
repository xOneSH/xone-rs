"""Fixtures of ci/codeql_triage.py: dismissals follow the fingerprint, not the line number."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "codeql_triage.py"
HEAD = "| Rule | Location | Fingerprint | Reason |\n|---|---|---|---|\n"


def result(rule, path, line, fp=None, level=None):
    r = {"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                                              "region": {"startLine": line}}}]}
    if fp:
        r["partialFingerprints"] = {"primaryLocationLineHash": fp}
    if level:
        r["level"] = level
    return r


def sarif(*res):
    rules = [{"id": "rust/log-injection", "defaultConfiguration": {"level": "error"}},
             {"id": "rust/cleartext-logging", "defaultConfiguration": {"level": "warning"}}]
    return {"runs": [{"tool": {"driver": {"rules": rules}}, "results": list(res)}]}


def run(res, doc, files=None, lang="rust"):
    d = Path(tempfile.mkdtemp())
    (d / "r.sarif").write_text(json.dumps(sarif(*res)))
    (d / "triage.md").write_text("# triage\n\n" + HEAD + doc)
    for name, text in (files or {}).items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text)
    return subprocess.run(["python3", "-I", str(SCRIPT), str(d / "r.sarif"), str(d / "triage.md"), lang,
                           "--root", str(d)], capture_output=True, text=True)


ROW = "| rust/log-injection | a/tests/t.rs:10 | 1f2e3d4c5b6a7980:1 | test-only |\n"


class CodeqlTriage(unittest.TestCase):
    def test_dismissal_survives_a_line_move(self):
        p = run([result("rust/log-injection", "a/tests/t.rs", 37, "1f2e3d4c5b6a7980:1")], ROW)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("1 error   dismissed rust/log-injection", p.stdout)

    def test_same_line_other_fingerprint_is_open(self):
        p = run([result("rust/log-injection", "a/tests/t.rs", 10, "0000000000000000:1")], ROW)
        self.assertEqual(p.returncode, 1)
        self.assertIn("ERROR rust/log-injection a/tests/t.rs:10 0000000000000000:1", p.stderr)

    def test_occurrence_index_is_part_of_the_key(self):
        p = run([result("rust/log-injection", "a/tests/t.rs", 10, "1f2e3d4c5b6a7980:1"),
                 result("rust/log-injection", "a/tests/t.rs", 90, "1f2e3d4c5b6a7980:2")], ROW)
        self.assertEqual(p.returncode, 1)
        self.assertIn("1f2e3d4c5b6a7980:2", p.stderr)

    def test_other_rule_or_path_is_not_dismissed(self):
        for rule, path in (("rust/cleartext-logging", "a/tests/t.rs"), ("rust/log-injection", "b/t.rs")):
            p = run([result(rule, path, 10, "1f2e3d4c5b6a7980:1", level="error")], ROW)
            self.assertEqual(p.returncode, 1, (rule, path))

    def test_stale_row_fails(self):
        p = run([], ROW)
        self.assertEqual(p.returncode, 1)
        self.assertIn("STALE row (triage.md line 5): rust/log-injection a/tests/t.rs 1f2e3d4c5b6a7980:1", p.stderr)

    def test_stale_row_of_other_language_is_ignored(self):
        self.assertEqual(run([], ROW, lang="actions").returncode, 0)

    def test_open_warning_does_not_fail(self):
        p = run([result("rust/cleartext-logging", "a/src/x.rs", 4, "abcdabcdabcdabcd:1")], "")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("1 warning open      rust/cleartext-logging", p.stdout)

    def test_old_line_keyed_row_does_not_dismiss(self):
        old = "| rust/log-injection | a/tests/t.rs:10 | test-only |\n"
        p = run([result("rust/log-injection", "a/tests/t.rs", 10, "1f2e3d4c5b6a7980:1")], old)
        self.assertEqual(p.returncode, 1)
        self.assertIn("ERROR rust/log-injection", p.stderr)

    def test_line_text_hash_without_fingerprint(self):
        files = {"a/src/x.rs": "fn main() {\n    info!(\"{}\", peer);\n}\n"}
        import hashlib
        key = "text:" + hashlib.sha256(b'info!("{}", peer);').hexdigest()[:16]
        row = f"| rust/log-injection | a/src/x.rs:2 | {key} | reviewed |\n"
        self.assertEqual(run([result("rust/log-injection", "a/src/x.rs", 2)], row, files).returncode, 0)
        files["a/src/x.rs"] = "\n\n" + files["a/src/x.rs"]
        self.assertEqual(run([result("rust/log-injection", "a/src/x.rs", 4)], row, files).returncode, 0)
        files["a/src/x.rs"] = "fn main() {\n    info!(\"{}\", other);\n}\n"
        self.assertEqual(run([result("rust/log-injection", "a/src/x.rs", 2)], row, files).returncode, 1)

    def test_digest_ignores_result_order_and_checkout(self):
        a = [result("rust/log-injection", "a/t.rs", 3, "1111111111111111:1"),
             result("rust/cleartext-logging", "b/t.rs", 9, "2222222222222222:1")]
        outs = []
        for res in (a, a[::-1]):
            d = Path(tempfile.mkdtemp())
            doc = sarif(*res)
            doc["runs"][0]["invocations"] = [{"toolExecutionNotifications": [{"message": {"text": str(d)}}]}]
            (d / "r.sarif").write_text(json.dumps(doc))
            p = subprocess.run(["python3", "-I", str(SCRIPT), "--digest", str(d / "r.sarif")],
                               capture_output=True, text=True, check=True)
            outs.append(p.stdout)
        self.assertEqual(outs[0], outs[1])
        self.assertRegex(outs[0], r"^[0-9a-f]{64} 2\n$")

    def test_repo_digest_file_is_well_formed(self):
        lines = [l.split() for l in (ROOT / "docs/security/codeql-sarif.sha256").read_text().splitlines()
                 if l and not l.startswith("#")]
        self.assertTrue(lines)
        for f in lines:
            self.assertIn(f[3], ("file", "results"), f)
            self.assertRegex(f[4], r"^[0-9a-f]{64}$", f)

    def test_repo_triage_doc_rows_all_parse(self):
        doc = (ROOT / "docs/security/codeql-triage.md").read_text().splitlines()
        table = [l for l in doc if l.startswith("| rust/") or l.startswith("| actions/")]
        self.assertTrue(table)
        import importlib.util
        spec = importlib.util.spec_from_file_location("codeql_triage", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        parsed = mod.rows(ROOT / "docs/security/codeql-triage.md")
        self.assertEqual(sum(len(v) for v in parsed.values()), len(table))
        for (rule, path, fp), lines in parsed.items():
            self.assertRegex(fp, r"^([0-9a-f]{1,16}:\d+|text:[0-9a-f]{16})$", (rule, path))
            self.assertEqual(len(lines), 1, f"duplicate row {rule} {path} {fp}")


if __name__ == "__main__":
    unittest.main()
