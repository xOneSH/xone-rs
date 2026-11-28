import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OPS = ROOT / "ops/tools/xone-ops"


def run(*a):
    return subprocess.run(["bash", str(OPS), *a], capture_output=True, text=True)


class Dispatcher(unittest.TestCase):
    def test_list_names_every_tool_file(self):
        r = run("list")
        self.assertEqual(r.returncode, 0)
        names = set(r.stdout.split())
        for f in (ROOT / "ops/tools").glob("xone-*"):
            if f.name != "xone-ops" and f.suffix in (".py", ".sh"):
                self.assertIn(f.stem[len("xone-"):], names, f.name)

    def test_unknown_and_malformed_names_exit_2(self):
        self.assertEqual(run("nope").returncode, 2)
        self.assertEqual(run("../x").returncode, 2)
        self.assertEqual(run().returncode, 2)

    def test_tool_runs_with_its_arguments_and_status(self):
        r = run("preflight", "os", "--json")
        self.assertIn(r.returncode, (0, 1))
        self.assertIn('"os"', r.stdout)
        self.assertEqual(run("ports").returncode, 2)  # a tool without arguments prints usage, status 2
        self.assertIn("xone-ports.py", run("ports").stdout)

    def test_shell_tool_is_reachable(self):
        r = run("rollback-restore")
        self.assertEqual(r.returncode, 1)  # the tool's own missing-argument error
        self.assertIn("datadir", r.stderr)

    def test_makefile_has_ops_check(self):
        mk = (ROOT / "Makefile").read_text()
        self.assertIn("ops-check:", mk)
        self.assertIn("test_ops_*.py", mk)


if __name__ == "__main__":
    unittest.main()
