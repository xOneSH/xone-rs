"""#687: release channels: stable never resolves to a preview, plans keep their version, platforms checked first."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "ops/xone-channel.py"


def rel(v, ch, q=None, plats=("linux-x86_64",)):
    return {"version": v, "channel": ch, "datadir_format": 1, "platforms": {p: f"xone-{v}-{p}" for p in plats}, "qualification": q}


class Channels(unittest.TestCase):
    def run_tool(self, releases, *args):
        d = Path(tempfile.mkdtemp())
        (d / "c.json").write_text(json.dumps({"version": 1, "releases": releases}))
        env = dict(os.environ, XONE_CHANNELS_FILE=str(d / "c.json"))
        return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True, env=env), d

    def test_repo_file_is_valid(self):
        r = subprocess.run([sys.executable, str(TOOL), "check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_stable_never_resolves_to_preview(self):
        r, _ = self.run_tool([rel("0.2.0", "preview"), rel("0.1.0", "stable", "https://q")], "resolve", "--channel", "stable", "--platform", "linux-x86_64")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("version 0.1.0 [stable]", r.stdout)
        r, _ = self.run_tool([rel("0.2.0", "preview")], "resolve", "--channel", "stable", "--platform", "linux-x86_64")
        self.assertEqual(r.returncode, 1)
        r, _ = self.run_tool([rel("0.3.0", "stable")], "check")
        self.assertEqual(r.returncode, 1)

    def test_plan_keeps_exact_version(self):
        r, d = self.run_tool([rel("0.1.0", "preview")], "resolve", "--channel", "preview", "--platform", "linux-x86_64", "--plan", "PLAN")
        plan = Path(tempfile.mkdtemp()) / "plan.json"
        env = dict(os.environ, XONE_CHANNELS_FILE=str(d / "c.json"))
        run = lambda: subprocess.run([sys.executable, str(TOOL), "resolve", "--channel", "preview", "--platform", "linux-x86_64", "--plan", str(plan)], capture_output=True, text=True, env=env)
        self.assertEqual(run().returncode, 0)
        (d / "c.json").write_text(json.dumps({"version": 1, "releases": [rel("0.1.0", "preview"), rel("0.2.0", "preview")]}))
        self.assertIn("version 0.1.0", run().stdout)

    def test_missing_platform_reported(self):
        r, _ = self.run_tool([rel("0.1.0", "preview")], "resolve", "--channel", "preview", "--platform", "linux-aarch64")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no artifact for linux-aarch64", r.stderr)


if __name__ == "__main__":
    unittest.main()
