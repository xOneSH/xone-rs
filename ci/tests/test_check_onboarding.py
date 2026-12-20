"""Failing fixtures of ci/check-onboarding.py: each breach in a copy of the real tree must exit 1."""
from pathlib import Path
import json
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "check-onboarding.py"
KEEP = ["docs/ops", "docs/cli/flags.md", "docs/rpc/methods.md", "bin/xone/src/flags.rs", "bin/xone/src/main.rs",
        "README.md", "conformance/harness/RUNS.md"]


def copy():
    d = Path(tempfile.mkdtemp())
    for k in KEEP:
        s, t = ROOT / k, d / k
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(s, t) if s.is_dir() else shutil.copy(s, t)
    return d


def run(d):
    return subprocess.run(["python3", "-I", str(SCRIPT), str(d)], capture_output=True, text=True)


class Onboarding(unittest.TestCase):
    def test_real_tree_passes(self):
        self.assertEqual(run(ROOT).returncode, 0, run(ROOT).stdout)

    def test_renamed_command_fails(self):
        d = copy()
        f = d / "bin/xone/src/flags.rs"
        f.write_text(f.read_text().replace('Command::new("doctor")', 'Command::new("check-host")'))
        m = d / "bin/xone/src/main.rs"
        m.write_text(m.read_text().replace('"doctor"', '"check-host"'))
        r = run(d)
        self.assertEqual(r.returncode, 1)
        self.assertIn("host-check", r.stdout)

    def test_planned_capability_in_a_quickstart_fails(self):
        d = copy()
        f = d / "README.md"
        f.write_text(f.read_text() + "\n```sh\nxone setup\n```\n")
        r = run(d)
        self.assertEqual(r.returncode, 1)
        # the registry marks guided-setup not-qualified (it was `planned` before)
        self.assertIn("guided-setup is not-qualified", r.stdout)

    def test_a_planned_status_is_refused_the_same_way(self):
        d = copy()
        reg = d / "docs/ops/capabilities.json"
        j = json.loads(reg.read_text())
        for c in j["capabilities"]:
            if c["id"] == "guided-setup":
                c["status"] = "planned"
        reg.write_text(json.dumps(j))
        f = d / "README.md"
        f.write_text(f.read_text() + "\n```sh\nxone setup\n```\n")
        self.assertIn("guided-setup is planned", run(d).stdout)

    def test_working_without_evidence_fails(self):
        d = copy()
        f = d / "docs/ops/capabilities.json"
        j = json.loads(f.read_text())
        j["capabilities"][0]["evidence"] = []
        f.write_text(json.dumps(j))
        self.assertIn("working without evidence", run(d).stdout)

    def test_stale_matrix_fails(self):
        d = copy()
        f = d / "docs/ops/support-matrix.md"
        f.write_text(f.read_text().replace("not-qualified", "working", 1))
        self.assertIn("out of date", run(d).stdout)

    def test_ethereum_working_without_evidence_fails(self):
        d = copy()
        f = d / "docs/ops/capabilities.json"
        j = json.loads(f.read_text())
        j["ethereum"]["matrix"]["hoodi"]["validate-propose"] = ["working", ""]
        f.write_text(json.dumps(j))
        self.assertIn("ethereum matrix hoodi/validate-propose: working without evidence", run(d).stdout)

    def test_ethereum_working_on_the_status_page_fails(self):
        d = copy()
        f = d / "docs/ops/capabilities.json"
        j = json.loads(f.read_text())
        j["ethereum"]["matrix"]["hoodi"]["validate-attest"][0] = "working"
        f.write_text(json.dumps(j))
        self.assertIn("needs a run record", run(d).stdout)

    def test_ethereum_missing_evidence_file_fails(self):
        d = copy()
        f = d / "docs/ops/capabilities.json"
        j = json.loads(f.read_text())
        j["ethereum"]["matrix"]["sepolia"]["follow"] = ["working", "docs/ops/nope.md"]
        f.write_text(json.dumps(j))
        self.assertIn("missing evidence", run(d).stdout)

    def test_ethereum_stale_table_fails(self):
        d = copy()
        f = d / "docs/ops/support-matrix.md"
        t = f.read_text()
        i = t.index("## Ethereum")
        f.write_text(t[:i] + t[i:].replace("not-qualified", "working", 1))
        self.assertIn("out of date", run(d).stdout)


if __name__ == "__main__":
    unittest.main()
