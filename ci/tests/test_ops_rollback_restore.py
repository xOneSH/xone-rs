import os
import shutil
import tempfile
import unittest
from pathlib import Path

import ops_sandbox

SCRIPT = Path(__file__).resolve().parents[2] / "ops/tools/xone-rollback-restore.sh"


def run(d, bk, **env):
    # in the ops sandbox: stubbed PATH (no systemctl), temp HOME and TMPDIR, no caller environment
    with ops_sandbox.Sandbox() as sb:
        r = sb.run(SCRIPT, d, bk, env=env)
        assert sb.forbidden_calls() == [], sb.forbidden_calls()
        return r


class Rollback(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        r = Path(self.t.name)
        self.d, self.b = r / "dd", r / "dd.pre"
        for p, v in ((self.d, "new"), (self.b, "old")):
            (p / "xone").mkdir(parents=True)
            (p / "xone/head").write_text(v)

    def tearDown(self):
        self.t.cleanup()

    def signer(self):
        for p, v in ((self.d, "round-9"), (self.b, "round-3")):
            (p / "xone/safety").mkdir(parents=True)
            (p / "xone/safety/record").write_text(v)

    def test_follower_ok_and_second_run_refuses(self):
        r = run(self.d, self.b)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.d / "xone/head").read_text(), "old")
        self.assertEqual((Path(str(self.d) + ".failed") / "xone/head").read_text(), "new")
        self.assertNotEqual(run(self.d, self.b).returncode, 0)
        self.assertEqual((Path(str(self.d) + ".failed") / "xone/head").read_text(), "new")

    def test_signer_keeps_current_record(self):
        self.signer()
        self.assertEqual(run(self.d, self.b).returncode, 0)
        self.assertEqual((self.d / "xone/safety/record").read_text(), "round-9")
        self.assertEqual((Path(str(self.d) + ".failed") / "xone/safety/record").read_text(), "round-9")

    def test_missing_current_record_stops_before_swap(self):
        (self.b / "xone/safety").mkdir(parents=True)
        r = run(self.d, self.b)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.d / "xone/head").read_text(), "new")
        self.assertFalse(Path(str(self.d) + ".failed").exists())

    def test_empty_record_and_failed_copy_stop_before_swap(self):
        (self.d / "xone/safety").mkdir(parents=True)
        self.assertNotEqual(run(self.d, self.b).returncode, 0)
        (self.d / "xone/safety/record").write_text("round-9")
        r = run(self.d, self.b, CP="false")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.d / "xone/safety/record").read_text(), "round-9")
        self.assertFalse(Path(str(self.d) + ".failed").exists())

    def test_running_node_lock_on_safety_rec_stops(self):
        # the node flocks safety.rec (FileSafety::open); no LOCK file exists. Whichever of the
        # two names is held, with or without the other present, the script stops before the swap.
        import fcntl
        for held, other in (("safety.rec", None), ("safety.rec", "LOCK"), ("LOCK", "safety.rec"), ("LOCK", None)):
            with self.subTest(held=held, other=other):
                shutil.rmtree(self.d / "xone/safety", ignore_errors=True)
                (self.d / "xone/safety").mkdir(parents=True)
                if other:
                    (self.d / "xone/safety" / other).write_text("")
                with open(self.d / "xone/safety" / held, "w") as f:
                    fcntl.flock(f, fcntl.LOCK_EX)
                    r = run(self.d, self.b)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("still holds", r.stderr)
                self.assertFalse(Path(str(self.d) + ".failed").exists())
                self.assertEqual((self.d / "xone/head").read_text(), "new")
        shutil.rmtree(self.d / "xone/safety")
        (self.d / "xone/safety").mkdir()
        (self.d / "xone/safety/safety.rec").write_text("")
        self.assertEqual(run(self.d, self.b).returncode, 0)

    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_unreadable_record_stops(self):
        self.signer()
        os.chmod(self.d / "xone/safety/record", 0)
        self.assertNotEqual(run(self.d, self.b).returncode, 0)
        self.assertFalse(Path(str(self.d) + ".failed").exists())


if __name__ == "__main__":
    unittest.main()
