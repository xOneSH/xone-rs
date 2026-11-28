"""#630: answer files render deterministic plans, refuse missing input and inline secrets."""
import json, subprocess, sys, tempfile, unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[2] / "ops/xone-answers.py"
GOOD = {"version": 1, "instance": "apothem", "network": "apothem", "datadir": "/data/xone/apothem",
        "preset": "follower", "ports": {"p2p": 30304, "http": 8555}, "ethstats_secret_file": "/etc/xone/ap.secret"}


def run(answers, cmd="render"):
    f = Path(tempfile.mkdtemp()) / "a.json"
    f.write_text(json.dumps(answers))
    return subprocess.run([sys.executable, str(TOOL), cmd, str(f)], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=20)


class Answers(unittest.TestCase):
    def test_identical_answers_identical_plan(self):
        a, b = run(GOOD), run(dict(reversed(list(GOOD.items()))))
        self.assertEqual(a.returncode, 0, a.stderr)
        self.assertEqual(a.stdout, b.stdout)
        self.assertIn("P2P_PORT=30304", a.stdout)

    def test_missing_required_exits_without_prompt(self):
        r = run({"version": 1, "network": "apothem"}, "check")
        self.assertEqual(r.returncode, 1)
        self.assertIn("instance: required", r.stderr)
        self.assertIn("datadir: required", r.stderr)

    def test_secrets_only_as_files(self):
        self.assertEqual(run(dict(GOOD, ethstats_secret="hunter2")).returncode, 1)
        self.assertEqual(run(dict(GOOD, nodename="password123")).returncode, 1)
        out = run(GOOD).stdout
        self.assertIn("EnvironmentFile=/etc/xone/ap.secret", out)
        self.assertNotIn("ETHSTATS_SECRET=", out.split("--- /etc/xone/apothem.env ---")[1].split("--- /etc/systemd")[0])

    def test_colliding_ports_refused(self):
        self.assertEqual(run(dict(GOOD, ports={"p2p": 30303, "http": 30303})).returncode, 1)


if __name__ == "__main__":
    unittest.main()
