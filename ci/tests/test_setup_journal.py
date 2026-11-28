"""#629: ops/xone-setup-journal.py resumes, redoes changed steps and stores no secret."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

S = str(pathlib.Path(__file__).resolve().parents[2] / "ops" / "xone-setup-journal.py")


class JournalTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        self.j = os.path.join(self.d, "setup.json")
        self.art = os.path.join(self.d, "cfg")
        self.count = os.path.join(self.d, "count")

    def tearDown(self):
        self.t.cleanup()

    def run_step(self, *extra, step="cfg"):
        cmd = f'echo x >> {self.count}; echo "$0" > {self.art}'
        return subprocess.run([sys.executable, S, "run", self.j, step, "--artifact", self.art, "--",
                               "sh", "-c", cmd, "PASSWORD=synthetic-secret", *extra], capture_output=True, text=True)

    def runs(self):
        with open(self.count) as f:
            return len(f.readlines())

    def test_resume_skip_and_redo(self):
        self.assertEqual(self.run_step().returncode, 0)
        self.assertEqual(self.run_step().returncode, 0)
        self.assertEqual(self.runs(), 1)  # second run skipped
        with open(self.art, "w") as f:
            f.write("edited\n")
        self.run_step()
        self.assertEqual(self.runs(), 2)  # a changed artifact invalidates the step
        with open(self.j) as f:
            self.assertNotIn("synthetic-secret", f.read())
        self.assertEqual(os.stat(self.j).st_mode & 0o777, 0o600)

    def test_failed_step_is_repeated(self):
        r = subprocess.run([sys.executable, S, "run", self.j, "bad", "--", "false"], capture_output=True)
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.j))
        r = subprocess.run([sys.executable, S, "run", self.j, "x", "--artifact", self.art + ".none", "--", "true"], capture_output=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
